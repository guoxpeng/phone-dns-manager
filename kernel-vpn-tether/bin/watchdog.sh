#!/system/bin/sh
# watchdog.sh -- 看门狗（v7.3 加固：单实例 + 尊重禁用）
# 职责：主守护(kvt.sh watch)或DNS分流守护意外死亡时自动拉起。
# 历史问题：重复启动产生 4 个实例，每 20 秒各查一遍 → 浪费；本版加 mkdir 锁保证唯一。
M=/data/adb/modules/kernel-vpn-tether
KVT=$M/bin/kvt.sh
LOG=/data/adb/kvt.log
LOCK=/data/adb/kvt-watchdog.lock

# 单实例锁（mkdir 原子操作）
mkdir "$LOCK" 2>/dev/null || exit 0
echo $$ > "$LOCK/pid" 2>/dev/null
trap 'rm -rf "$LOCK" 2>/dev/null' EXIT INT TERM

while :; do
  sleep 20
  [ -f "$M/disable" ] || [ -f "$M/remove" ] && exit 0
  # 主守护判活
  _alive=0
  _wp=$(cat /data/adb/kvt-watch.lock/pid 2>/dev/null)
  if [ -n "$_wp" ] && [ -d "/proc/$_wp" ] && \
     tr '\0' ' ' < "/proc/$_wp/cmdline" 2>/dev/null | grep -q 'kvt.sh watch'; then _alive=1; fi
  if [ "$_alive" -eq 0 ]; then
    printf '%s 看门狗: 守护进程不见了, 重新拉起\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
    setsid sh "$KVT" watch </dev/null >/dev/null 2>&1 &
  fi
  # DNS分流守护判活
  _calive=0
  _cp=$(cat /data/adb/kvt-chinadns.lock/pid 2>/dev/null)
  if [ -n "$_cp" ] && [ -d "/proc/$_cp" ] && \
     tr '\0' ' ' < "/proc/$_cp/cmdline" 2>/dev/null | grep -q 'chinadns-guard.sh'; then _calive=1; fi
  if [ "$_calive" -eq 0 ] && [ -f "$M/bin/chinadns-guard.sh" ]; then
    setsid sh "$M/bin/chinadns-guard.sh" </dev/null >/dev/null 2>&1 &
  fi
  # v7.9: DNS生命线守护(dns-lifeline)判活 —— 它是"死代理自愈"的唯一执行者:
  #       1053失效时自动放行53走系统DNS。没有它, DNS黑洞保护会随它一起消失。
  _lalive=0
  _lp=$(cat /data/adb/kvt-lifeline.lock/pid 2>/dev/null)
  if [ -n "$_lp" ] && [ -d "/proc/$_lp" ] && \
     tr '\0' ' ' < "/proc/$_lp/cmdline" 2>/dev/null | grep -q 'dns-lifeline.sh'; then _lalive=1; fi
  if [ "$_lalive" -eq 0 ] && [ -f "$M/bin/dns-lifeline.sh" ]; then
    printf '%s 看门狗: DNS生命线守护不见了, 重新拉起\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
    setsid sh "$M/bin/dns-lifeline.sh" </dev/null >/dev/null 2>&1 &
  fi
done
