#!/system/bin/sh
# watchdog.sh -- 看门狗（v7.3 加固：单实例 + 尊重禁用）
# 职责：主守护(kvt.sh watch)或DNS分流守护意外死亡时自动拉起。
# 历史问题：重复启动产生 4 个实例，每 20 秒各查一遍 → 浪费；本版加 mkdir 锁保证唯一。
M=/data/adb/modules/kernel-vpn-tether
KVT=$M/bin/kvt.sh
LOG=/data/adb/kvt.log
LOCK=/data/adb/kvt-watchdog.lock

# ---- 单实例锁 ----
# v7.40 结构补齐(照搬 ts-watchdog v4.3 已验证实现):
#   原来是 `mkdir "$LOCK" || exit 0`。/data 重启后不清空, 若看门狗被 kill,
#   旧锁目录成孤儿 → mkdir 必然失败 → 启动即退出 → 主守护/DNS守护再没人拉起。
#   现在先判持有者: 活着才退出, 死了就抢锁。cmdline 校验防 PID 复用。
if ! mkdir "$LOCK" 2>/dev/null; then
  _olp=$(cat "$LOCK/pid" 2>/dev/null)
  if [ -n "$_olp" ] && [ -d "/proc/$_olp" ] && \
     tr '\0' ' ' < "/proc/$_olp/cmdline" 2>/dev/null | grep -q 'kernel-vpn-tether/bin/watchdog.sh'; then
    exit 0
  fi
  rm -rf "$LOCK" 2>/dev/null
  mkdir "$LOCK" 2>/dev/null || exit 0
fi
echo $$ > "$LOCK/pid" 2>/dev/null
# 只删属于自己的锁(照搬主守护 v4.8): 若锁已被新实例接管, 不误删
trap '[ "$(cat "$LOCK/pid" 2>/dev/null)" = "$$" ] && rm -rf "$LOCK" 2>/dev/null' EXIT INT TERM

while :; do
  # v7.40.4: 20 秒 → 10 秒。实测杀主守护后 11 秒才被拉起; 10 秒一轮把最坏等待减半。
  #   每轮开销约 30ms(ps + 几个 /proc 读), 可忽略。
  sleep 10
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
  # v7.40 网络事件触发器判活
  #   v7.40.1 加两项: ①进程被 SIGSTOP/变成僵尸也要算死(实测 SIGSTOP 25 秒没人发现);
  #            ②它下面的 ip monitor 子进程没了也算死(没监听=收不到事件)。
  _ealive=0
  _ep=$(cat /data/adb/kvt-net.lock/pid 2>/dev/null)
  if [ -n "$_ep" ] && [ -d "/proc/$_ep" ] && \
     tr '\0' ' ' < "/proc/$_ep/cmdline" 2>/dev/null | grep -q 'net-event.sh'; then
    _ealive=1
    _est=$(awk '{print $3}' "/proc/$_ep/stat" 2>/dev/null)
    case "$_est" in T|t|Z|X) _ealive=0 ;; esac
    if [ "$_ealive" -eq 1 ]; then
      _emc=$(ps -A -o PID,PPID,ARGS 2>/dev/null | awk -v p="$_ep" '$2==p && /ip monitor/ {c++} END{print c+0}')
      [ "${_emc:-0}" -ge 1 ] || _ealive=0
    fi
  fi
  if [ "$_ealive" -eq 0 ]; then
    # 先把挂死/幽灵的实例杀掉, 再拉新的(否则锁被占着, 新实例会自己退出)
    _ekilled=0
    if [ -n "$_ep" ] && [ -d "/proc/$_ep" ]; then
      printf '%s 看门狗: 网络事件触发器挂死/异常(state=%s), 强制重启\n' "$(date '+%m-%d %H:%M:%S')" "$_est" >> "$LOG" 2>/dev/null
      kill -9 "$_ep" 2>/dev/null
      sleep 2
      _ekilled=1
    fi
    if [ -f "$M/bin/net-event.sh" ]; then
      # 刚刚才因为挂死杀过就不重复记一条"不见了"
      [ "$_ekilled" = "1" ] || printf '%s 看门狗: 网络事件触发器不见了, 重新拉起\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
      setsid sh "$M/bin/net-event.sh" </dev/null >/dev/null 2>&1 &
    fi
  else
    # 幽灵写手清理: 不是锁主人、也不是锁主人的子进程(管道子 shell)的 net-event 杀掉
    _ep2="$_ep"
    for _q in $(ps -A -o PID,PPID,ARGS 2>/dev/null | awk -v o="$_ep2" '/bin\/net-event\.sh/ {if ($1!=o && $2!=o) print $1}'); do
      kill -9 "$_q" 2>/dev/null
    done
  fi
done
