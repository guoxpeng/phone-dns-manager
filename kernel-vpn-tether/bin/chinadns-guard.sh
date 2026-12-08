#!/system/bin/sh
# chinadns-guard.sh -- KVT 内嵌 DNS 域名分流守护 (P2/P3)
# 借鉴 chinadns-ng (zfl9), DNS 完全自主, 不依赖 NetProxy/shellscaled 的 DNS 功能.
# 原理: 全机53 -> REDIRECT 127.0.0.1:5353(chinadns-ng) -> 按域名分流:
#   国内域名(chnlist) -> 国内DNS(119.29.29.29, 由mangle打mark绕过shellscaled劫持)
#   国外域名 -> 127.0.0.1#1053 (Tailscale隧道DoH, 防污染)
# 保命: FO=1(无VPN)不接管; chinadns-ng挂了立即撤REDIRECT回退, 绝不断网.

M=/data/adb/modules/kernel-vpn-tether
BIN=$M/bin/chinadns-ng
LIST=$M/bin/chnlist.txt
CHINA_DNS=119.29.29.29
LISTEN=5353
MARK=0x10000000
MMASK=0x1e000000
LOG=/data/adb/kvt.log
LOCK=/data/adb/kvt-chinadns.lock
FO=/data/adb/kvt.failopen

# ---- 单实例锁(PID复用防护, 同主守护) ----
if ! mkdir "$LOCK" 2>/dev/null; then
  _lp=$(cat "$LOCK/pid" 2>/dev/null)
  _alive=0
  if [ -n "$_lp" ] && [ -d "/proc/$_lp" ] && \
     tr '\0' ' ' < "/proc/$_lp/cmdline" 2>/dev/null | grep -q 'chinadns-guard.sh'; then
    _alive=1
  fi
  [ "$_alive" = "1" ] && exit 0
  rm -rf "$LOCK"; mkdir "$LOCK" 2>/dev/null || exit 0
fi
echo $$ > "$LOCK/pid" 2>/dev/null
trap 'rm -rf "$LOCK" 2>/dev/null' EXIT

log() { printf '%s %s\n' "$(date '+%m-%d %H:%M:%S')" "$1" >> "$LOG" 2>/dev/null; }

# 撤掉本模块装的DNS分流规则(回退用)
cleanup_rules() {
  _i=0
  while [ $_i -lt 5 ] && iptables -t nat -D OUTPUT -p udp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 5 ] && iptables -t nat -D OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 5 ] && iptables -t nat -D OUTPUT -m mark --mark "$MARK/$MMASK" -j RETURN 2>/dev/null; do _i=$((_i+1)); done
  iptables -t mangle -D OUTPUT -d "$CHINA_DNS" -p udp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
  iptables -t mangle -D OUTPUT -d "$CHINA_DNS" -p tcp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
}

# 装DNS分流规则(幂等)
install_rules() {
  # v6.3: 幂等检查 —— 规则齐全且顺序正确时什么都不做, 避免每轮删建产生空窗。
  # 只有检测到规则缺失/重复时才原子重建。kvt.sh 已在 chinadns 运行时避让,
  # 这里不会再有其它守护竞争 nat 链首。
  _ret=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "-m mark --mark $MARK/$MMASK -j RETURN")
  _red=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "REDIRECT --to-ports $LISTEN")
  _mng=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- "-d $CHINA_DNS")
  # 期望: RETURN=1, REDIRECT=2(udp+tcp), mangle=2(udp+tcp)
  if [ "$_ret" = "1" ] && [ "$_red" = "2" ] && [ "$_mng" = "2" ]; then
    # 再确认顺序: RETURN行号 < REDIRECT行号
    _rl=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -n -- "-m mark --mark $MARK/$MMASK -j RETURN" | head -1 | cut -d: -f1)
    _dl=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -n -- "REDIRECT --to-ports $LISTEN" | head -1 | cut -d: -f1)
    if [ -n "$_rl" ] && [ -n "$_dl" ] && [ "$_rl" -lt "$_dl" ]; then
      return 0   # 全部正确, 不动
    fi
  fi
  # --- 规则不全/顺序错, 原子重建 ---
  iptables -t mangle -S OUTPUT 2>/dev/null | grep -- "-d $CHINA_DNS" | grep -- "$MARK" | \
  while read -r _lr; do iptables -t mangle -D ${_lr#-A } 2>/dev/null; done
  iptables -t mangle -I OUTPUT 1 -d "$CHINA_DNS" -p udp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
  iptables -t mangle -I OUTPUT 1 -d "$CHINA_DNS" -p tcp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
  _i=0
  while [ $_i -lt 8 ] && iptables -t nat -D OUTPUT -p udp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 8 ] && iptables -t nat -D OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 8 ] && iptables -t nat -D OUTPUT -m mark --mark "$MARK/$MMASK" -j RETURN 2>/dev/null; do _i=$((_i+1)); done
  # 插入: RETURN最后插到链首 => 顺序 RETURN, REDIRECT(tcp/udp)
  iptables -t nat -I OUTPUT 1 -p udp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null
  iptables -t nat -I OUTPUT 1 -p tcp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null
  iptables -t nat -I OUTPUT 1 -m mark --mark "$MARK/$MMASK" -j RETURN 2>/dev/null
}

start_chinadns() {
  [ -x "$BIN" ] && [ -s "$LIST" ] || return 1
  # v6.5: trust组双上游并发(采纳最快返回):
  #   ① 127.0.0.1#1053 -- Tailscale MagicDNS(本地,最快,隧道DoH)
  #   ② tls://8.8.8.8 -- DoT兜底: nekobox等普通VPN场景,1053无上游时经VPN隧道解析干净
  # 内核VPN(Tailscale)和普通VPN(nekobox)国外域名都能正确解析, 保护账号。
  setsid "$BIN" -b 127.0.0.1 -l "$LISTEN" -m "$LIST" \
    -c "udp://$CHINA_DNS" -t '127.0.0.1#1053' -t 'tls://8.8.8.8' -d gfw \
    --timeout-sec 4 --cache 4096 -N </dev/null >/dev/null 2>&1 &
  return 0
}

# 首次进入先清理残留(避免旧规则导致黑洞)
cleanup_rules
log "DNS分流守护启动: chinadns-ng 监听$LISTEN, 国内DNS=$CHINA_DNS"

_NEED_CLEAN=0
while :; do
  sleep 2
  # 模块禁用/卸载 -> 全清退出(含杀掉二进制, 否则REDIRECT撤了但5353仍监听/被别的规则指到)
  [ -f "$M/disable" ] || [ -f "$M/remove" ] && { cleanup_rules; for _p in $(pidof chinadns-ng 2>/dev/null); do kill -9 "$_p" 2>/dev/null; done; log "DNS分流: 模块已禁用, 清理规则+退出"; exit 0; }

  _fo=$(cat "$FO" 2>/dev/null)
  if [ "$_fo" = "1" ]; then
    # 无VPN降级态: 不接管DNS. 若上一轮装过规则则撤掉
    if [ "$_NEED_CLEAN" = "1" ]; then
      cleanup_rules
      _NEED_CLEAN=0
      log "DNS分流: FO=1无VPN, 已撤分流规则交还系统DNS"
    fi
    continue
  fi

  # 有VPN(FO=0): 确保 chinadns-ng 活着
  if ! pidof chinadns-ng >/dev/null 2>&1; then
    cleanup_rules          # 进程没了先撤规则, 避免REDIRECT到死端口断网
    start_chinadns
    sleep 1
    if pidof chinadns-ng >/dev/null 2>&1; then
      install_rules
      # v6.2: 首次启用分流时刷一次netd缓存, 清掉之前(系统DNS/降级期)缓存的污染IP,
      # 让国内App立即用上chinadns-ng解析的国内IP, 不必等TTL自然过期。
      setprop net.dnschange "$(( $(date +%s) % 1000000 ))" 2>/dev/null
      _NEED_CLEAN=1
      log "DNS分流: chinadns-ng已启动, 规则已装, 已刷netd缓存"
    else
      log "DNS分流: chinadns-ng启动失败, 保持系统DNS(不断网)"
    fi
  else
    # 活着: 周期性确保规则在(主守护重插shellscaled_dns可能挤乱顺序)
    install_rules
    _NEED_CLEAN=1
  fi
done
