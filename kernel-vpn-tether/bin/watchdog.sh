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
  # v7.38 修「守护卡死没人管」:
  #   原来只判断【进程是否存在】。守护如果卡在某个管道读/等子进程上(进程还在,
  #   但主循环已经不跑了), 看门狗会认为它活着 → 永远不重启 → 整个模块静默失效
  #   (实测: kvt.stat 停止更新, 分流规则不再维护, 用户表现为"网络突然不对了")。
  #   修法: 加【心跳检测】—— 守护每轮都会更新 /data/adb/kvt.stat 的 ts,
  #         若这个时间戳超过 30 秒没变, 说明主循环卡住 → 强制杀掉重启。
  _alive=0
  _wp=$(cat /data/adb/kvt-watch.lock/pid 2>/dev/null)
  if [ -n "$_wp" ] && [ -d "/proc/$_wp" ] && \
     tr '\0' ' ' < "/proc/$_wp/cmdline" 2>/dev/null | grep -q 'kvt.sh watch'; then _alive=1; fi
  # 心跳: kvt.stat 的 ts 超过 30 秒未更新 = 主循环卡死
  if [ "$_alive" -eq 1 ]; then
    _st=$(awk -F= '/^ts=/{print $2; exit}' /data/adb/kvt.stat 2>/dev/null)
    _now=$(date +%s 2>/dev/null)
    if [ -n "$_st" ] && [ -n "$_now" ]; then
      _idle=$(( _now - _st ))
      # v7.39 阈值从 30 秒放宽到 180 秒:
      #   原 30 秒太紧 —— 守护偶尔要做的重活(建 6000+ 条国内路由表 / 重建域名定向表)
      #   可能超过 30 秒, 会被误判成"卡死"而强制重启。
      #   实测事故(2026-12-11 19:58~20:01): 看门狗连续三次报"心跳超时(31/32/47s)"并
      #   杀掉守护 → 用户侧网络反复中断。180 秒足以覆盖任何正常的重活,
      #   而真正的死锁(永久阻塞)仍然会被抓到, 只是晚一点。
      if [ "$_idle" -gt 180 ]; then
        printf '%s 看门狗: 守护心跳超时(%ss未更新), 强制重启\n' "$(date '+%m-%d %H:%M:%S')" "$_idle" >> "$LOG" 2>/dev/null
        kill -9 "$_wp" 2>/dev/null
        sleep 2
        _alive=0
      fi
    fi
  fi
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
