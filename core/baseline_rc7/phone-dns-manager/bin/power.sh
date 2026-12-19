#!/system/bin/sh
# bin/power.sh -- 唯一总开关（彻底清理后台与 ip monitor 子进程，无孤儿残留）
MODDIR="${0%/bin/*}"
. "$MODDIR/lib/common.sh"
. "$MODDIR/lib/probe.sh"
. "$MODDIR/lib/firewall.sh"
. "$MODDIR/lib/dns.sh"
. "$MODDIR/lib/policy.sh"

POWER_LOCK="$RUN_DIR/power.lock"

kill_daemons() {
  local pid tries=0
  pid=$(cat "$LOOP_LOCK/pid" 2>/dev/null)
  case "$pid" in ''|*[!0-9]*) return 0 ;; esac
  tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fxq "$MODDIR/bin/event-loop.sh" || return 0
  rm -f "$RUN_DIR/stopped"
  mkfifo "$RUN_DIR/stopped" || return 1
  exec 8<>"$RUN_DIR/stopped"
  notify_loop stop
  IFS= read -r -t 50 ack <&8
  exec 8>&-
  rm -f "$RUN_DIR/stopped"
  [ "$ack" = stopped ] || [ ! -f "$LOOP_LOCK/pid" ]
}

case "$1" in
  status)
    [ -f "$DISABLED_FLAG" ] && echo "off" || echo "on"
    ;;
  toggle)
    if [ -f "$DISABLED_FLAG" ]; then
      exec sh "$0" on
    else
      exec sh "$0" off
    fi
    ;;
  off)
    ensure_dirs
    acquire_lock "$POWER_LOCK" "power" 8 || { echo "busy"; exit 1; }
    : > "$DISABLED_FLAG"
    if ! kill_daemons || ! policy_reconcile 1 >/dev/null 2>&1; then
      release_lock "$POWER_LOCK"
      exit 1
    fi
    pdm_log "总开关已关闭：全部规则已清空，已交还系统原生网络"
    release_lock "$POWER_LOCK"
    echo "off"
    ;;
  on)
    ensure_dirs
    acquire_lock "$POWER_LOCK" "power" 8 || { echo "busy"; exit 1; }
    running_pid=$(cat "$LOOP_LOCK/pid" 2>/dev/null)
    # 必须校验持有者确为本模块 event-loop：仅 kill -0 会在 PID 被无关
    # 进程复用时误判"已在运行"，从而跳过启动，模块静默停摆。
    if [ ! -f "$DISABLED_FLAG" ] && [ -p "$WAKE_FIFO" ] &&
       _pdm_owner_alive "$running_pid"; then
      notify_loop
      release_lock "$POWER_LOCK"
      echo "on"
      exit 0
    fi
    rm -f "$DISABLED_FLAG" "$FP_FILE" "$STATUS_FILE"
    pdm_log "总开关已开启：正在拉起事件驱动引擎"
    rm -f "$RUN_DIR/ready"
    mkfifo "$RUN_DIR/ready" || { release_lock "$POWER_LOCK"; exit 1; }
    exec 8<>"$RUN_DIR/ready"
    sh "$MODDIR/service.sh" now 8>&- </dev/null >/dev/null 2>&1 &
    IFS= read -r -t 5 ack <&8
    exec 8>&-
    rm -f "$RUN_DIR/ready"
    if [ "$ack" != ready ]; then
      : > "$DISABLED_FLAG"
      kill_daemons
      release_lock "$POWER_LOCK"
      echo "未收到事件引擎启动确认" >&2
      exit 1
    fi
    release_lock "$POWER_LOCK"
    echo "on"
    ;;
  *)
    echo "用法: sh power.sh {on|off|toggle|status}"
    exit 1
    ;;
esac
