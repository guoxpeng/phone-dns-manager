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
# v7.41 多上游并发: 单上游(119.29.29.29)在部分网络会整条超时(实测3次全TO>5s),
#   改为3个国内上游并发, chinadns-ng 采纳最快返回(实测8~14ms)。
#   CHINA_DNS      = 空格分隔的上游IP列表, 供 mangle 逐个打mark(防自家查询被REDIRECT劫持)
#   CHINA_DNS_ARG  = 逗号分隔的 udp:// 完整地址, 供 chinadns -c 使用
CHINA_DNS="223.5.5.5 114.114.114.114 180.76.76.76"
CHINA_DNS_ARG="udp://223.5.5.5,udp://114.114.114.114,udp://180.76.76.76"
CHINA_N=3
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

# ---- v7.39 判活: 只认本模块的 chinadns-ng, 而且必须真绑上端口 ----
# 旧版只 pidof: 进程起来但端口没绑上(被别的进程占着)也照样装 REDIRECT → DNS 黑洞;
# pidof 还可能命中别的模块的同名进程。
_cn_pid() {
  for _p in $(pidof chinadns-ng 2>/dev/null); do
    [ -d "/proc/$_p" ] || continue
    tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -q "$BIN" && { printf '%s' "$_p"; return 0; }
  done
  return 1
}
_cn_bound() {
  [ -n "$(_cn_pid)" ] || return 1
  ss -lun 2>/dev/null | grep -q "127.0.0.1:$LISTEN"
}
# 端口被别的进程占着(不是本模块的 chinadns-ng)
_port_foreign() {
  ss -lun 2>/dev/null | grep -q "127.0.0.1:$LISTEN" && [ -z "$(_cn_pid)" ]
}

# 撤掉本模块装的DNS分流规则(回退用)
cleanup_rules() {
  _i=0
  while [ $_i -lt 5 ] && iptables -w 1 -t nat -D OUTPUT -p udp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 5 ] && iptables -w 1 -t nat -D OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 5 ] && iptables -w 1 -t nat -D OUTPUT -m mark --mark "$MARK/$MMASK" -j RETURN 2>/dev/null; do _i=$((_i+1)); done
  for _cd in $CHINA_DNS; do
    iptables -w 1 -t mangle -D OUTPUT -d "$_cd" -p udp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
    iptables -w 1 -t mangle -D OUTPUT -d "$_cd" -p tcp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
  done
}

# v7.39: 交还系统 DNS 时把 v6 的 53 REJECT 也撤掉, 否则 v6 解析仍被拒
# (旧版 cleanup_rules 只清 nat, 不动 ip6tables filter)
cleanup_v6_reject() {
  _i=0
  while [ "$_i" -lt 5 ] && ip6tables -w 1 -D OUTPUT -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do _i=$((_i+1)); done
}

# 装DNS分流规则(幂等)
install_rules() {
  # v7.23 修 IPv6 绕过(优先于下面的幂等早退, 每次都要查):
  #   IPv4 的 REDIRECT→5353 拦不住 IPv6 查询, 而 netd 给 wlan0 下发的 DNS 是纯 IPv6
  #   (fe80::a:1), ip6tables filter 里 `udp53 → shellscaled_dns` 又是个空链(直通),
  #   于是 IPv6 查询直达路由器、完全绕过 chinadns 的国内外分流(实测累计698个包)。
  #   修法: 谁劫持 IPv4 的 53, 谁就同时挡掉 IPv6 的 53, 逼解析器走 IPv4 → 进 REDIRECT。
  #   原先这个 REJECT 只在 dns_guard 里装, 而 dns_guard 要求 fo_tunnel_ok 且
  #   FO=1 时被主循环直接跳过 → 内核VPN关闭时永远装不上(潜伏缺陷)。
  # v7.39 修「规则无限累积」: 读失败(锁被占时 -S 返回空且 rc≠0)不能当成 0 条,
  #   插入后要看返回值; 发现多于 1 条就删到 1 条。(实测 1000 次调用有 7 次锁失败)
  _v6out=$(ip6tables -w 1 -S OUTPUT 2>/dev/null)
  if [ -n "$_v6out" ]; then
    _v6rej=$(printf '%s\n' "$_v6out" | grep -c -- '--dport 53 -j REJECT')
    if [ "$_v6rej" -eq 0 ]; then
      ip6tables -w 1 -I OUTPUT 1 -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null && \
        log "DNS分流: 补装 IPv6 DNS REJECT(防解析器绕过 chinadns)"
    elif [ "$_v6rej" -gt 1 ]; then
      _di=1
      while [ "$_di" -lt "$_v6rej" ]; do
        ip6tables -w 1 -D OUTPUT -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || break
        _di=$((_di+1))
      done
      log "DNS分流: 清掉多余的 IPv6 DNS REJECT(原有 $_v6rej 条)"
    fi
  fi

  # v6.3: 幂等检查 —— 规则齐全且顺序正确时什么都不做, 避免每轮删建产生空窗。
  # 只有检测到规则缺失/重复时才原子重建。kvt.sh 已在 chinadns 运行时避让,
  # 这里不会再有其它守护竞争 nat 链首。
  _ret=$(iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -c -- "-m mark --mark $MARK/$MMASK -j RETURN")
  _red=$(iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -c -- "REDIRECT --to-ports $LISTEN")
  _mng=0
  _cn_n=0
  for _cd in $CHINA_DNS; do
    _cn_n=$((_cn_n + 1))
    _mng=$((_mng + $(iptables -w 1 -t mangle -S OUTPUT 2>/dev/null | grep -c -- "-d $_cd")))
  done
  # 期望: RETURN=1, REDIRECT=2(udp+tcp), mangle=2*上游数
  #   上游数由 CHINA_DNS 列表实际长度算出, 不依赖 CHINA_N 常量(避免两者不一致导致每轮重建)
  _mng_want=$((2 * _cn_n))
  # v7.41 链首检查: 本模块的 RETURN 必须是 nat OUTPUT 的第1条规则。
  #   原因: NetProxy/sing-box 也用 -I OUTPUT 1 抢链首, 抢到之后它的
  #   `DNAT udp dpt:53 →172.19.0.2` 就排在 REDIRECT 之前, 全机 DNS 被它接管,
  #   它对部分域名直接回 REFUSED(实测 wxa.wxs.qq.com rcode=5) → 小程序环境加载失败。
  #   这里只要发现 RETURN 不在链首就触发重建(重建用 -I OUTPUT 1, 会把自己提到最前)。
  _first=$(iptables -w 1 -t nat -S OUTPUT 2>/dev/null | sed -n '2p')
  _head_ok=0
  case "$_first" in
    *"-m mark --mark $MARK/$MMASK -j RETURN"*) _head_ok=1 ;;
  esac
  if [ "$_ret" = "1" ] && [ "$_red" = "2" ] && [ "$_mng" = "$_mng_want" ] && [ "$_head_ok" = "1" ]; then
    # 再确认顺序: RETURN行号 < REDIRECT行号
    _rl=$(iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -n -- "-m mark --mark $MARK/$MMASK -j RETURN" | head -1 | cut -d: -f1)
    _dl=$(iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -n -- "REDIRECT --to-ports $LISTEN" | head -1 | cut -d: -f1)
    if [ -n "$_rl" ] && [ -n "$_dl" ] && [ "$_rl" -lt "$_dl" ]; then
      return 0   # 全部正确, 不动
    fi
  fi
  # --- 规则不全/顺序错, 原子重建 ---
  # v7.41 修正: 删除必须精确匹配本模块的上游IP, 不能用宽泛的 "-d " ,
  #   否则会误删其它模块带 -d 的 MARK 规则(原版只删 "-d $CHINA_DNS" 一条)。
  for _cd in $CHINA_DNS; do
    iptables -w 1 -t mangle -S OUTPUT 2>/dev/null | grep -- "-d $_cd" | grep -- "$MARK" | \
    while read -r _lr; do iptables -w 1 -t mangle -D ${_lr#-A } 2>/dev/null; done
  done
  for _cd in $CHINA_DNS; do
    iptables -w 1 -t mangle -I OUTPUT 1 -d "$_cd" -p udp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
    iptables -w 1 -t mangle -I OUTPUT 1 -d "$_cd" -p tcp --dport 53 -j MARK --set-mark "$MARK" 2>/dev/null
  done
  _i=0
  while [ $_i -lt 8 ] && iptables -w 1 -t nat -D OUTPUT -p udp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 8 ] && iptables -w 1 -t nat -D OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null; do _i=$((_i+1)); done
  _i=0
  while [ $_i -lt 8 ] && iptables -w 1 -t nat -D OUTPUT -m mark --mark "$MARK/$MMASK" -j RETURN 2>/dev/null; do _i=$((_i+1)); done
  # 插入: RETURN最后插到链首 => 顺序 RETURN, REDIRECT(tcp/udp)
  iptables -w 1 -t nat -I OUTPUT 1 -p udp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null
  iptables -w 1 -t nat -I OUTPUT 1 -p tcp --dport 53 -j REDIRECT --to-ports "$LISTEN" 2>/dev/null
  iptables -w 1 -t nat -I OUTPUT 1 -m mark --mark "$MARK/$MMASK" -j RETURN 2>/dev/null
}

start_chinadns() {
  [ -x "$BIN" ] && [ -s "$LIST" ] || return 1
  # v6.5: trust组双上游并发(采纳最快返回):
  #   ① tls://1.1.1.1 -- DoT兜底(实测可用, 返回 142.251.x 干净YouTube IP)
  # v7.17 两个修正:
  #   a) tls://8.8.8.8 → tls://1.1.1.1: 实测 8.8.8.8:853 被墙(nc超时), 1.1.1.1:853 可达。
  #   b) 移除 -t '127.0.0.1#1053': shellscaled-web 的 1053 对国外域名返回 SERVFAIL,
  #      且 chinadns 采纳其快速错误后不再等待 DoT → 国外域名全部 unknown host,
  #      面板DNS红色, 且"先直连再切换VPN"根本无从触发。实测去掉后 RCODE=0 拿到干净IP。
  # v7.39: 端口已被别的进程占着 → 不启动、不装规则(装了就走进黑洞)
  if _port_foreign; then
    log "DNS分流: 端口 $LISTEN 被其它进程占用, 不接管(避免DNS黑洞)"
    return 1
  fi
  setsid "$BIN" -b 127.0.0.1 -l "$LISTEN" -m "$LIST" \
    -c "$CHINA_DNS_ARG" -t 'tls://1.1.1.1' -d gfw \
    --timeout-sec 4 --cache 4096 -N </dev/null >/dev/null 2>&1 &
  # v7.39: 端口真绑上才算启动成功 —— 旧版只 pidof + sleep 1,
  #   进程在但没绑端口也会被判成功, 接着装 REDIRECT → 全机 DNS 黑洞。
  _i=0
  while [ "$_i" -lt 3 ]; do
    sleep 1
    _cn_bound && return 0
    _i=$((_i+1))
  done
  log "DNS分流: chinadns-ng 未在 3 秒内绑上 $LISTEN, 不装规则"
  return 1
}

# 首次进入先清理残留(避免旧规则导致黑洞)
cleanup_rules
log "DNS分流守护启动: chinadns-ng 监听$LISTEN, 国内DNS=$CHINA_DNS_ARG"

_NEED_CLEAN=0
while :; do
  sleep 2
  # v7.16 修复 TOCTOU 竞态: mkdir 成功 → echo $$ > pid 之间存在窗口, 同一时刻被拉起的
  #   两个实例会都读到空 pid、都判定"持有者已死"而各自抢锁 → 双实例并存(实测 14302/25703)。
  #   这里每轮复查锁归属: 锁已指向别的存活实例, 说明本实例是重复的, 立即退出。
  if [ -d "$LOCK" ]; then
    _me=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$_me" ] && [ "$_me" != "$$" ] && [ -d "/proc/$_me" ] && \
       tr '\0' ' ' < "/proc/$_me/cmdline" 2>/dev/null | grep -q 'chinadns-guard.sh'; then
      log "DNS分流: 检测到重复实例(锁属主=$_me), 本实例($$)退出"
      exit 0
    fi
  fi
  # v7.14 模块被禁用时【不清DNS】: 之前会 cleanup_rules + 杀 chinadns-ng + 退出,
  #   结果全机53只剩 shellscaled 的 1053 劫持; 而 1053 在隧道不通时是死代理 →
  #   所有域名解析 SERVFAIL = 全网断网(用户反复遇到"关了就没网、重启也没用")。
  #   现在: 保留 5353 分流(它有独立双上游, 不依赖1053), 只停掉分流路由即可。
  #   DNS 解析能力 > "模块禁用"的洁癖, 断网代价远大于此。
  if [ -f "$M/disable" ] || [ -f "$M/remove" ]; then
    # v7.16 节流: 只在首次进入禁用态记一次日志。原来每2秒打一条, 实测 5991 行日志里
    #   4699 行是它, 把 256KB 环形缓冲刷爆 → 断线现场证据全被冲掉。
    if [ "${_DIS_LOGGED:-0}" != "1" ]; then
      log "DNS分流: 模块已禁用, 保留5353域名分流能力(仅停分流路由)"
      _DIS_LOGGED=1
    fi
    _cn_bound || start_chinadns
    _cn_bound && install_rules
    # 不退出: 继续守护 DNS 分流, 只把 FO 状态清掉让主守护不再抢规则
    echo 0 > "$FO" 2>/dev/null
    continue
  fi
  _DIS_LOGGED=0   # 已离开禁用态 → 下次再被禁用时重新记一次日志

  _fo=$(cat "$FO" 2>/dev/null)
  if [ "$_fo" = "1" ]; then
    # v7.9 降级态不再完全交还系统DNS:
    #   实测本机SIM的运营商DNS(222.172.200.68/61.166.150.123)完全不能解析任何域名,
    #   FO=1时把53交还系统 → 全部解析失败 → 表现为"关了VPN/关了WiFi还是不通"。
    #   chinadns-ng 自带双上游(119.29.29.29 国内 + tls://8.8.8.8 DoT兜底), 不依赖1053也能工作
    #   → 降级态继续保持它接管: 国内域名走国内DNS(准确), 国外域名走DoT。
    #   仅当 chinadns-ng 本身死了才交还系统DNS。
    _cn_bound || start_chinadns
    if _cn_bound; then
      # v7.9: 降级态也要装 5353 链 —— chinadns 有独立双上游(119.29.29.29 + DoT),
      #       不依赖 1053; 而本机运营商DNS实测不可解析, 交还系统 = 全网解析失败。
      install_rules
      _NEED_CLEAN=0
    else
      cleanup_rules
      cleanup_v6_reject      # v7.39: 交还系统DNS时 v6 的 53 不能再被拒
      _NEED_CLEAN=0
      log "DNS分流: FO=1且chinadns起不来, 交还系统DNS"
    fi
    continue
  fi
  # 有VPN(FO=0): 确保 chinadns-ng 活着
  if ! _cn_bound; then
    cleanup_rules          # 进程没了先撤规则, 避免REDIRECT到死端口断网
    cleanup_v6_reject
    start_chinadns
    if _cn_bound; then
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
