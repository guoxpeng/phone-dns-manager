#!/system/bin/sh
MODDIR=${0%/*}
[ ! -f /data/adb/pdm/disabled ] && [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
if [ "$1" != now ] && [ "$(getprop sys.boot_completed)" != 1 ]; then
  /data/adb/ksu/bin/resetprop -w --timeout 180 sys.boot_completed 0 >/dev/null 2>&1
  [ "$(getprop sys.boot_completed)" = 1 ] || { echo "启动通知不可用，请手动启用" >&2; exit 1; }
fi
if [ "$1" = now ]; then exec setsid sh "$MODDIR/bin/event-loop.sh" </dev/null >/dev/null 2>&1; fi
setsid sh "$MODDIR/bin/event-loop.sh" </dev/null >/dev/null 2>&1 &
# 一次性启动确认：最多等 3 秒确认事件引擎确实驻留（已在运行视为成功）。
# 这是启动握手，不是轮询任务；失败时写日志，避免"静默启动失败"。
_w=0
while [ "$_w" -lt 15 ]; do
  _lp=$(cat /data/adb/pdm/runtime/loop.lock/pid 2>/dev/null)
  case "$_lp" in
    ''|*[!0-9]*) ;;
    *) tr '\0' '\n' < "/proc/$_lp/cmdline" 2>/dev/null | grep -Fxq "$MODDIR/bin/event-loop.sh" && exit 0 ;;
  esac
  sleep 0.2
  _w=$((_w + 1))
done
mkdir -p /data/adb/pdm/logs 2>/dev/null
printf '%s 事件引擎启动未确认（loop.lock 无有效持有者），请检查 pdm.log\n' "$(date '+%m-%d %H:%M:%S')" >> /data/adb/pdm/logs/pdm.log 2>/dev/null
exit 1
