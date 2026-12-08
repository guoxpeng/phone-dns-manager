#!/system/bin/sh
# watchdog.sh -- 看门狗
# 实测守护进程有时会凭空消失(被系统回收、或被 KernelSU 管理器的 force-stop 连带带走),
# 一旦消失, 热点接管和路由重建就全停了。这里每 20 秒确认一次, 不在就拉起来。

M=/data/adb/modules/kernel-vpn-tether
KVT=$M/bin/kvt.sh
LOG=/data/adb/kvt.log

while :; do
  sleep 20
  # FIX(2026-11-27): KernelSU/APatch 禁用模块时会在模块目录放 disable 文件。
  # 旧版看门狗不看它, 模块禁用后 20 秒内又把守护拉起来、重装路由和 DNS 劫持,
  # 等于"禁用"失效, 内核 VPN 无法独立运行。这里必须尊重禁用状态。
  if [ -f "$M/disable" ] || [ -f "$M/remove" ]; then
    printf '%s 看门狗: 模块已禁用, 看门狗退出\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
    exit 0
  fi
  # v5.6: 改用锁文件 pid + /proc cmdline 判活, 不再依赖 ps -o ARGS。
  # 实测本机 busybox ps 不支持 -o ARGS(报 bad -o argument), 导致判活恒为0,
  # 看门狗每20秒误拉一次守护(新实例又因锁退出) → 反复刷屏+浪费资源。
  _alive=0
  _wp=$(cat /data/adb/kvt-watch.lock/pid 2>/dev/null)
  if [ -n "$_wp" ] && [ -d "/proc/$_wp" ] && \
     tr '\0' ' ' < "/proc/$_wp/cmdline" 2>/dev/null | grep -q 'kvt.sh watch'; then
    _alive=1
  fi
  if [ "$_alive" -eq 0 ]; then
    printf '%s 看门狗: 守护进程不见了, 重新拉起\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
    setsid sh "$KVT" watch </dev/null >/dev/null 2>&1 &
  fi
  # v6.0: 看护DNS分流守护(挂了自动拉起, 它有自身单实例锁+fail-open保命)
  _calive=0
  _cp=$(cat /data/adb/kvt-chinadns.lock/pid 2>/dev/null)
  if [ -n "$_cp" ] && [ -d "/proc/$_cp" ] && \
     tr '\0' ' ' < "/proc/$_cp/cmdline" 2>/dev/null | grep -q 'chinadns-guard.sh'; then
    _calive=1
  fi
  if [ "$_calive" -eq 0 ] && [ -f "$M/bin/chinadns-guard.sh" ]; then
    setsid sh "$M/bin/chinadns-guard.sh" </dev/null >/dev/null 2>&1 &
  fi
done
