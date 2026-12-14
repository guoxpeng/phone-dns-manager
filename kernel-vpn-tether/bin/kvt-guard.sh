#!/system/bin/sh
# kvt-guard.sh -- 守门（只读告警版，不改任何网络行为）
# 职责: 检测"违反后不报错但会静默出错"的12条契约，只记日志，供评估零误报后再决定是否启用拦截
LOG=/data/adb/kvt-guard.log
IP=/system/bin/ip
MOD=/data/adb/modules/kernel-vpn-tether
QB=/data/adb/kvt-guard.baseline
mkdir -p "$QB" 2>/dev/null

log(){ printf '%s %s\n' "$(date '+%m-%d %H:%M:%S')" "$1" >> "$LOG" 2>/dev/null; }
warn(){ log "WARN [$1] $2"; }

echo "===== kvt-guard 检测 $(date '+%m-%d %H:%M:%S') =====" >> "$LOG"

# C1: 表1602严禁default
if $IP route show table 1602 2>/dev/null | grep -q '^default'; then
  warn C1 "表1602有default(优先级反转风险): $($IP route show table 1602 | grep '^default')"
fi

# C3: private_dns必须off
pd=$(settings get global private_dns_mode 2>/dev/null)
[ "$pd" = "off" ] || warn C3 "private_dns=$pd (非off, 853会绕过隧道泄漏)"

# C6: 国内表条数
#   v7.40.3: 原生态(没隧道/已降级)时 1603 本来就是空的, 不算异常 —— 否则每次巡检都误报。
cn4=$($IP route show table 1603 2>/dev/null | grep -c '/')
_tun6=0
for _t6 in tailscale0 netproxy xraytun0; do
  $IP -4 addr show dev "$_t6" 2>/dev/null | grep -q 'inet ' && _tun6=1
done
_fo6=$(cat /data/adb/kvt.failopen 2>/dev/null); [ "$_fo6" = "1" ] || _fo6=0
if [ "$_tun6" = "1" ] && [ "$_fo6" = "0" ]; then
  [ "$cn4" -ge 5500 ] || warn C6 "国内表1603只有$cn4条(<5500, 国内流量可能落VPN)"
fi

# C10: 名单App的UID覆盖
#   v7.40.3: UID 是"某台机器"的属性。先看微信装没装, 没装就不该报警(换机就永远报警)。
if pm list packages --user 0 2>/dev/null | grep -q 'com.tencent.mm'; then
  for u in 10382; do
    $IP rule show 2>/dev/null | grep -q "uidrange $u-$u lookup 1605" || warn C10 "微信UID $u 无直连规则(小程序漏VPN)"
  done
fi

# C12: 回退表僵尸项(>600s)
now=$(date +%s)
while read -r eip ets; do
  [ -n "$eip" ] || continue
  age=$(( now - ${ets:-0} ))
  [ "$age" -gt 600 ] && warn C12 "回退项 $eip 已存活${age}s(>600s僵尸)"
done < /data/adb/kvt-fallback.cache 2>/dev/null

# C7: 隧道判活是否走当前隧道(内核无关)
tun=""
for t in tailscale0 netproxy xraytun0; do
  $IP -4 addr show dev "$t" 2>/dev/null | grep -q 'inet ' && tun="$t"
done
if [ -n "$tun" ]; then
  eg=$($IP route get 8.8.8.8 2>/dev/null | head -1 | sed -n 's/.*dev \([^ ]*\).*/\1/p')
  [ "$eg" = "$tun" ] || warn C7 "探针出口=$eg 与当前隧道=$tun 不一致(隧道可能没真转发)"
fi

# 只告警不拦截，永远成功
exit 0
