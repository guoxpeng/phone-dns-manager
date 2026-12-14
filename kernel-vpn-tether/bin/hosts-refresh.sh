#!/system/bin/sh
# hosts-refresh.sh -- 后台刷新 hosts 兜底 (v7.40)
# 原来在主循环里同步跑 24 个 DoH 查询(每个 1~6 秒), 实测会堵住守护 7~24 秒。
# 现在由守护在后台拉起: 自带锁 + 30 分钟冷却(成功失败都算), 绝不阻塞主循环。
M=/data/adb/modules/kernel-vpn-tether
LK=/data/adb/kvt-hosts.lock
CD=/data/adb/kvt-hosts.cooldown
mkdir "$LK" 2>/dev/null || exit 0
trap 'rm -rf "$LK"' EXIT
_now=$(date +%s)
_last=$(cat "$CD" 2>/dev/null); [ -n "$_last" ] || _last=0
[ $(( _now - _last )) -lt 1800 ] && exit 0
echo "$_now" > "$CD" 2>/dev/null
sh "$M/bin/hosts-update.sh" update >/dev/null 2>&1
exit 0
