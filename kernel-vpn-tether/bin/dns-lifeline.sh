#!/system/bin/sh
# dns-lifeline.sh -- DNS 生命线(v4.5)
# 唯一职责: 无VPN时确保 KVT_FO 的 ACCEPT 链永远在 nat OUTPUT 链首,
# 防止 shellscaled/magic_v2ray 把 REDIRECT->1053 插到链首导致软重启/切网断网。
# 极轻: 每秒仅几次 iptables 查询, 不碰路由表/不 ping 域名/不 fork 重活。
M=/data/adb/modules/kernel-vpn-tether
LOG=/data/adb/kvt.log
# v4.8: 单实例锁(软重启重复执行service.sh时只留一个)
LOCK=/data/adb/kvt-lifeline.lock
if ! mkdir "$LOCK" 2>/dev/null; then
  _lp=$(cat "$LOCK/pid" 2>/dev/null)
  # v5.3: PID复用防护(同主守护) —— 必须校验cmdline确实是dns-lifeline.sh
  _lp_alive=0
  if [ -n "$_lp" ] && [ -d "/proc/$_lp" ] && \
     tr '\0' ' ' < "/proc/$_lp/cmdline" 2>/dev/null | grep -Eq '(^| )sh +[^ ]*dns-lifeline\.sh([ ]|$)'; then
    _lp_alive=1
  fi
  [ "$_lp_alive" = "1" ] && exit 0
  rm -rf "$LOCK"; mkdir "$LOCK" 2>/dev/null || exit 0
fi
echo $$ > "$LOCK/pid" 2>/dev/null
trap 'rm -rf /data/adb/kvt-lifeline.lock 2>/dev/null' EXIT

# v7.9 KVT_FO 插入位置: 必须在 chinadns 的 5353 REDIRECT 之后 ——
#       否则 KVT_FO 的 ACCEPT 会先命中, 把53全部放行到系统DNS(本机运营商DNS不可解析),
#       反而绕过 chinadns 的域名分流 → 国内域名拿不到准确国内IP。
_dl_fo_pos() {
  _p=1
  while :; do
    _l=$(iptables -t nat -S OUTPUT 2>/dev/null | sed -n "$((_p+1))p")
    case "$_l" in
      *"-j KVT_BOOT"*|*"-j KVT_FO"*|*"--to-ports 5353"*) _p=$((_p+1)) ;;
      *) break ;;
    esac
  done
  printf %s "$_p"
}

while :; do
  sleep 2
  # v7.16 修复 TOCTOU 竞态(同 chinadns-guard): mkdir 成功 → echo $$ > pid 之间有窗口,
  #   同一时刻被拉起的两个实例会都读到空 pid、都判定"持有者已死"而各自抢锁 → 双实例并存。
  #   这里每轮复查锁归属: 锁已指向别的存活实例, 说明本实例是重复的, 立即退出。
  if [ -d "$LOCK" ]; then
    _me=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$_me" ] && [ "$_me" != "$$" ] && [ -d "/proc/$_me" ] && \
       tr '\0' ' ' < "/proc/$_me/cmdline" 2>/dev/null | grep -Eq 'dns-lifeline\.sh'; then
      exit 0
    fi
  fi
  # v7.0: 模块禁用\/卸载时, 彻底清掉保命链再退出
  # v7.14 模块禁用时【不退出、不清DNS能力】: 退出后全机53只剩 shellscaled 的1053劫持,
  #   而1053在隧道不通时是死代理 → 所有域名SERVFAIL = 全网断网(用户反复踩坑)。
  #   这里继续守护: 保证 KVT_FO 兜底与 chinadns 分流都在, DNS 永远可用。
  if [ -f "$M/disable" ] || [ -f "$M/remove" ]; then
    _dfo=$(cat /data/adb/kvt.failopen 2>/dev/null)
    if [ "$_dfo" = "1" ] && ! iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j KVT_FO'; then
      iptables -t nat -N KVT_FO 2>/dev/null
      iptables -t nat -F KVT_FO 2>/dev/null
      iptables -t nat -A KVT_FO -p udp --dport 53 -j ACCEPT 2>/dev/null
      iptables -t nat -A KVT_FO -p tcp --dport 53 -j ACCEPT 2>/dev/null
      iptables -t nat -I OUTPUT 1 -j KVT_FO 2>/dev/null
      printf '%s DNS生命线: 模块已禁用, 保留DNS兜底\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
    fi
    continue
  fi

  # ============================================================
  # v7.7 死代理自愈(本守护的核心职责, 独立于主守护):
  #   背景(实测): Tailscale 隧道每10秒掉一次 → shellscaled 的 magicdns-proxy(1053)
  #   失去上游 → 但 nat OUTPUT 里的 "dport 53 -j shellscaled_dns" 劫持链还在
  #   → 全机 DNS 查询被送进死代理 → SERVFAIL → 表现为"全网不通"。
  #   这就是"关掉 DNS 管理反而恢复"的原因(关掉时把链清了)。
  #   修复: 独立探测 1053 是否真能解析; 不能 → 自动建 KVT_FO 放行53(走系统原生DNS);
  #         恢复 → 自动撤 KVT_FO(交还隧道DNS)。全程不依赖主守护存活。
  # ============================================================
  # 只在"确实存在53劫持"时才做事, 平时零开销
  _hij=$(iptables -t nat -S OUTPUT 2>\/dev\/null | grep -cE 'dport 53 -j (shellscaled_dns|REDIRECT --to-ports 1053)')
  if [ "$_hij" -eq 0 ]; then
    # 没有劫持 → 若 KVT_FO 还在(降级残留)则撤掉, 恢复正常分流
    if iptables -t nat -S OUTPUT 2>\/dev\/null | grep -q -- '-j KVT_FO'; then
      i=0; while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j KVT_FO 2>\/dev\/null; do i=$((i+1)); done
      printf '%s DNS生命线: 无劫持链, 撤除KVT_FO放行\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>\/dev\/null
    fi
    continue
  fi
  # 节流: 探测时间存文件(跨循环持久; 否则 while 体内赋值每轮重置 → 节流失效 → 每2秒探测一次耗电)
  _now=$(date +%s 2>/dev/null)
  _last_probe=$(cat /data/adb/kvt-dlslast.probe 2>/dev/null)
  [ -n "$_last_probe" ] || _last_probe=0
  if [ $((_now - _last_probe)) -lt 30 ]; then
    continue
  fi
  echo "$_now" > /data/adb/kvt-dlslast.probe 2>/dev/null
  # 判据A(零开销): 隧道接口活着吗? tailscale0/netproxy/xraytun0 任一有IPv4 = 隧道活
  for _ti in tailscale0 netproxy xraytun0; do
    if ip -4 addr show dev "$_ti" 2>/dev/null | grep -q 'inet '; then _ok=1; break; fi
  done
  # 判据B(实探): 1053 是否真能解析(UDP DNS查询, 毫秒级; rcode=0 才是有真上游)
  if [ "$_ok" = "1" ] && ss -lun 2>/dev/null | grep -q '127.0.0.1:1053'; then
    _q='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07baidu\x03com\x00\x00\x01\x00\x01'
    # v7.18 修复RCODE提取: -An 已去掉地址列, awk $4 是 flags 低字节(合法应答=0x80|RCODE,
    #   即128/130), 恒≠0 → 1053 永远被判死。正确做法: 取 hex 第7-8位(flags低字节) 再 &0x0f。
    _rh=$(printf "$_q" | timeout 3 nc -u -w2 127.0.0.1 1053 2>/dev/null | od -An -tx1 2>/dev/null | head -n1 | tr -d ' \n')
    _rc=$(( 0x$(printf '%s' "$_rh" | cut -c7-8) & 0xf ))
    [ "$_rc" = "0" ] || _ok=0
  else
    _ok=0
  fi
  if [ "$_ok" = "1" ]; then
    # 1053 正常 → 撤 KVT_FO, 让隧道DNS接管
    if iptables -t nat -S OUTPUT 2>\/dev\/null | grep -q -- '-j KVT_FO'; then
      i=0; while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j KVT_FO 2>\/dev\/null; do i=$((i+1)); done
      printf '%s DNS生命线: 1053恢复正常, 撤除KVT_FO放行\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>\/dev\/null
    fi
    continue
  fi
  # v7.9: 若 chinadns-ng 活着且它自己能用(5353可解析), 就不要建KVT_FO放行 ——
  #   否则会绕过 chinadns 的域名分流(国内域名要走119.29.29.29拿准确国内IP),
  #   且本机运营商DNS本身不可用时反而全网解析失败。
  #   只有 chinadns 也不可用时, 才退到系统DNS(最后兜底, 避免完全断网)。
  if pidof chinadns-ng >/dev/null 2>&1 && ss -lun 2>/dev/null | grep -q '127.0.0.1:5353'; then
    _cq='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07baidu\x03com\x00\x00\x01\x00\x01'
    # rcode = flags 低字节 = hex 第7-8位, RCODE = &0x0f。
    # v7.18 修复: 旧写法 cut -c9-10 取的是 QDCOUNT 高字节, 对正常查询恒为 0 →
    #   chinadns 真坏了也永远判"正常", 只能靠进程/端口在不在兜底, 发现不了上游全挂。
    _crch=$(printf "$_cq" | timeout 3 nc -u -w2 127.0.0.1 5353 2>/dev/null | od -An -tx1 2>/dev/null | head -1 | tr -d ' \n' | cut -c7-8)
    _crc=$(( 0x${_crch:-ff} & 0xf ))
    if [ "$_crc" = "0" ]; then
      # chinadns 正常 → 撤掉KVT_FO, 交还域名分流; 同时清零失败计数
      _FO_FAIL=0
      if iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j KVT_FO'; then
        i=0; while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j KVT_FO 2>/dev/null; do i=$((i+1)); done
        printf '%s DNS生命线: chinadns正常, 撤除KVT_FO放行\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
      fi
      continue
    fi
  fi
  # chinadns 也不行 → 建 KVT_FO 放行53, DNS 走系统原生(不断网)
  # v7.18 迟滞: 单次探测超时(timeout 3 nc)就建链会误伤 —— KVT_FO 是 ACCEPT53 插在链首,
  #   一建就绕过 chinadns 的 5353 分流, DNS 全交给系统DNS(本机运营商DNS实测不可解析)
  #   → 立刻全网解析失败。实测日志每2分钟"建→约30秒后拆"反复抖动正是这么来的。
  #   现在要求连续 3 轮(约6秒)都失败才建; 探测成功一轮立刻清零。
  _FO_FAIL=$(( ${_FO_FAIL:-0} + 1 ))
  [ "$_FO_FAIL" -lt 3 ] && continue
  _first=$(iptables -t nat -S OUTPUT 2>/dev/null | sed -n '2p')
  case "$_first" in
    *"-j KVT_FO"*) continue ;;
  esac
  iptables -t nat -N KVT_FO 2>/dev/null
  iptables -t nat -F KVT_FO 2>/dev/null
  iptables -t nat -A KVT_FO -p udp --dport 53 -j ACCEPT 2>/dev/null
  iptables -t nat -A KVT_FO -p tcp --dport 53 -j ACCEPT 2>/dev/null
  i=0; while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j KVT_FO 2>/dev/null; do i=$((i+1)); done
    iptables -t nat -I OUTPUT $(_dl_fo_pos) -j KVT_FO 2>/dev/null
  printf '%s DNS生命线: DNS全不可用, 放行53走系统DNS\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
  continue
  continue

  # v4.8: 尊重主守护的FO状态 —— 主守护fo_exit(有VPN)后FO_STATUS=0, 这里不能重建KVT_FO。
  # 只有主守护明确判定"无隧道降级"(FO=1)且链丢了才补。这样避免和fo_exit打架。
  [ "$(cat \/data\/adb\/kvt.failopen 2>\/dev\/null)" = "1" ] || continue
  _first=$(iptables -t nat -S OUTPUT 2>\/dev\/null | sed -n '2p')
  case "$_first" in
    *"-j KVT_FO"*) continue ;;
  esac
  _has=$(iptables -t nat -S KVT_FO 2>\/dev\/null | grep -c -- 'dport 53 -j ACCEPT')
  if [ "$_has" -ge 2 ]; then
    iptables -t nat -D OUTPUT -j KVT_FO 2>\/dev\/null
    iptables -t nat -I OUTPUT $(_dl_fo_pos) -j KVT_FO 2>/dev/null
  else
    iptables -t nat -N KVT_FO 2>\/dev\/null
    iptables -t nat -F KVT_FO 2>\/dev\/null
    iptables -t nat -A KVT_FO -p udp --dport 53 -j ACCEPT 2>\/dev\/null
    iptables -t nat -A KVT_FO -p tcp --dport 53 -j ACCEPT 2>\/dev\/null
    iptables -t nat -I OUTPUT $(_dl_fo_pos) -j KVT_FO 2>/dev/null
  fi
  printf '%s DNS生命线: 修复KVT_FO链首\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>\/dev\/null
done
