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

while :; do
  sleep 2
  # v7.0: 模块禁用/卸载时, 彻底清掉保命链再退出(否则禁用后53仍被KVT_FO ACCEPT,
  # 交还原生网络时留残留)。用户硬要求: 关掉模块=走手机原来的上网方式。
  [ -f "$M/disable" ] || [ -f "$M/remove" ] && {
    iptables -t nat -S OUTPUT 2>/dev/null | grep -- '-j KVT_FO' | while read -r _lr; do iptables -t nat -D ${_lr#-A } 2>/dev/null; done
    iptables -t nat -F KVT_FO 2>/dev/null; iptables -t nat -X KVT_FO 2>/dev/null
    exit 0
  }
  # v4.8: 尊重主守护的FO状态 —— 主守护fo_exit(有VPN)后FO_STATUS=0, 这里不能重建KVT_FO。
  # 只有主守护明确判定"无隧道降级"(FO=1)且链丢了才补。这样避免和fo_exit打架。
  [ "$(cat /data/adb/kvt.failopen 2>/dev/null)" = "1" ] || continue
  # 降级态: 确保 KVT_FO 存在且为 OUTPUT 第一条
  _first=$(iptables -t nat -S OUTPUT 2>/dev/null | sed -n '2p')
  case "$_first" in
    *"-j KVT_FO"*) continue ;;  # 已在链首, 什么都不做
  esac
  _has=$(iptables -t nat -S KVT_FO 2>/dev/null | grep -c -- 'dport 53 -j ACCEPT')
  if [ "$_has" -ge 2 ]; then
    # 链内容已对, 只是顺序被挤 —— 只重插跳转, 不F链(避免清空窗口)
    iptables -t nat -D OUTPUT -j KVT_FO 2>/dev/null
    iptables -t nat -I OUTPUT 1 -j KVT_FO 2>/dev/null
  else
    # 链不存在/内容不全 —— 重建
    iptables -t nat -N KVT_FO 2>/dev/null
    iptables -t nat -F KVT_FO 2>/dev/null
    iptables -t nat -A KVT_FO -p udp --dport 53 -j ACCEPT 2>/dev/null
    iptables -t nat -A KVT_FO -p tcp --dport 53 -j ACCEPT 2>/dev/null
    iptables -t nat -I OUTPUT 1 -j KVT_FO 2>/dev/null
  fi
  # v4.8: 不再写 FO_STATUS(那是主守护的权威状态, 写了会污染)
  printf '%s DNS生命线: 修复KVT_FO链首\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
done
