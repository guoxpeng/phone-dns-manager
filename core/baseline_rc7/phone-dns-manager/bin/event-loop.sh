#!/system/bin/sh
MODDIR=${0%/bin/*}
. "$MODDIR/lib/common.sh"
ensure_dirs
[ ! -f "$DISABLED_FLAG" ] || exit 0
if grep -q '^0::/apps/uid_' /proc/$$/cgroup; then
  echo "$$" > /sys/fs/cgroup/cgroup.procs || { pdm_log "无法退出冻结组，请从开机服务启动"; exit 1; }
fi
acquire_lock "$LOOP_LOCK" loop 2 || exit 0
# 回收上一代遗留子进程：event-loop 被 SIGKILL 时 trap 不执行，
# ip monitor / inotifyd / watch-ipn 会成为孤儿常驻并持续占用资源，
# 且旧 pid 文件会被无关进程复用。拿到锁后（确认无并存实例）按
# cmdline 精确校验再回收，避免 PID 复用导致误杀无关进程。
for _of in "$MON_PID_FILE" "$RUN_DIR/observer.pid" "$RUN_DIR/ipn.pid"; do
  _opid=$(cat "$_of" 2>/dev/null)
  case "$_opid" in ''|*[!0-9]*) rm -f "$_of" 2>/dev/null; continue ;; esac
  if [ -d "/proc/$_opid" ]; then
    _ocmd=$(tr '\0' ' ' < "/proc/$_opid/cmdline" 2>/dev/null)
    case "$_ocmd" in
      *"monitor link addr route"*|*inotifyd*phone-dns-manager*|*watch-ipn*)
        pdm_log "回收上代遗留子进程 pid=$_opid"
        kill "$_opid" 2>/dev/null ;;
    esac
  fi
  rm -f "$_of" 2>/dev/null
done
# 事件引擎是全模块唯一常驻进程，提高存活优先级避免被 LMK 静默回收。
# 一旦它消失，网络变化将不再触发状态机，模块表现为"卡死不切换"。
echo -1000 > /proc/$$/oom_score_adj 2>/dev/null
monitor_pid= worker= seq=0 dirty=0 failures=0 crashes=0
stop_ipn() {
  [ -z "$ipn" ] || kill "$ipn" 2>/dev/null
  [ -z "$parser" ] || kill "$parser" 2>/dev/null
  ipn=; parser=
  rm -f "$RUN_DIR/ipn.pid" "$RUN_DIR/ipn.pipe"
}
sync_ipn() {
  if [ ! -s "$HOME_PIN" ]; then stop_ipn; return; fi
  [ -z "$ipn" ] || return 0
  [ -x /data/adb/ksu/bin/tailscale ] || return 0
  rm -f "$RUN_DIR/ipn.pipe"
  mkfifo "$RUN_DIR/ipn.pipe" || return 1
  # Filter the subscription in memory. Never store the preferences or peer data.
  awk '/"ExitNodeID":|^[[:space:]]*"State":/ {if (old[$1]!=$2){old[$1]=$2;print "pdm:ipn";fflush()}}
       END {print "pdm:ipn-eof";fflush()}' < "$RUN_DIR/ipn.pipe" >&3 &
  parser=$!
  /data/adb/ksu/bin/tailscale debug watch-ipn --peer-changes=false --peer-patches=false 3>&- > "$RUN_DIR/ipn.pipe" 2>/dev/null &
  ipn=$!
  echo "$ipn" > "$RUN_DIR/ipn.pid"
}
cleanup() {
  stop_ipn
  trap - EXIT TERM INT
  [ -z "$observer" ] || kill "$observer" 2>/dev/null
  rm -f "$RUN_DIR/observer.pid"
  [ -z "$monitor_pid" ] || kill "$monitor_pid" 2>/dev/null
  if [ -n "$worker" ]; then
    rm -f "$RUN_DIR/generation"
    wait "$worker" 2>/dev/null
  fi
  rm -f "$WAKE_FIFO" "$MON_PID_FILE" "$RUN_DIR/generation"
  release_lock "$LOOP_LOCK"
  [ ! -p "$RUN_DIR/stopped" ] || echo stopped 1<>"$RUN_DIR/stopped"
}
trap cleanup EXIT
trap 'exit 0' TERM INT
rm -f "$WAKE_FIFO" "$FP_FILE"
mkfifo "$WAKE_FIFO" || exit 1
exec 3<>"$WAKE_FIFO"
start_monitor() {
  (
    /system/bin/ip -rcvbuf 8388608 monitor link addr route rule 3>&- >"$WAKE_FIFO" 2>>"$LOG_FILE" &
    child=$!
    echo "$child" > "$MON_PID_FILE"
    trap 'kill "$child" 2>/dev/null; exit' TERM INT
    wait "$child"
    printf 'pdm:eof\n' >&3
  ) &
  monitor_pid=$!
}
# Only one job may run and only one generation can be pending.
dispatch() {
  [ -z "$worker" ] && [ "$dirty" != 0 ] || return 0
  current=$seq
  (
    timeout -k 2 90 sh "$MODDIR/bin/reconcile.sh" "$current" "$dirty" 3>&- </dev/null
    printf 'pdm:done:%s:%s\n' "$current" "$?" >&3
  ) &
  worker=$!
  dirty=0
}
record_event() {
  local priority=1
  case "$1" in
    pdm:done:*)
      case "$1" in pdm:done:"$current":*) ;; *) return ;; esac
      wait "$worker" 2>/dev/null
      worker=
      case "$1" in *:0|*:75) ;; *) pdm_log "策略执行异常或已超时，等待下一次真实事件"; rm -f "$FP_FILE" ;; esac
      return ;;
    pdm:eof)
      failures=$((failures+1))
      if [ "$failures" -lt 3 ]; then start_monitor; else
        rm -f "$MON_PID_FILE"
        pdm_log "内核通知不可用，撤销接管，等待用户操作"
        : > "$RUN_DIR/no-monitor"
      fi ;;
    pdm:resolver-exit)
      [ ! -s "$RUN_DIR/chinadns.pid" ] || return
      crashes=$((crashes+1))
      priority=2
      if [ "$crashes" -gt 2 ]; then : > "$RUN_DIR/crash-stop"; fi ;;
    pdm:apply) sync_ipn; if [ -f "$RUN_DIR/no-monitor" ]; then failures=0; rm -f "$RUN_DIR/no-monitor"; start_monitor; fi; priority=2; crashes=0; rm -f "$RUN_DIR/crash-stop" ;;
    pdm:ipn-eof)
      if [ -n "$ipn" ] && ! kill -0 "$ipn" 2>/dev/null; then
        stop_ipn; pdm_log "家庭出口订阅断开，等待手动重新应用"
      else return; fi ;;
    pdm:settings|pdm:ipn) ;;
    # 配置变更（mode/域名列表等）必须强制重建：priority=2 让 reconcile
    # 跳过"回摆检测"，否则 uplink_fp 不含配置内容会被误判为网络波动而跳过。
    pdm:config) sync_ipn; crashes=0; rm -f "$RUN_DIR/crash-stop"; priority=2 ;;
    Deleted*"table 1616 "*|Deleted*"lookup 1616"*)
      [ -z "$worker" ] && [ -f "$RUN_DIR/smart.owner" ] || return
      priority=3 ;;
    Deleted*9300:*|Deleted*9301:*) [ -s "$HOME_PIN" ] || return ;;
    9300:*|9301:*) return ;;
    94[0-8][0-9]:*|Deleted\ 94[0-8][0-9]:*) return ;;
    *"table 1615 "*|*"table 1616 "*|*"lookup 1615"*|*"lookup 1616"*|*"proto 242 "*) return ;;
    # 真实网络上下文变化（上行链路/VPN 切换）：解析器失败计数与 crash-stop
    # 是"同一网络环境内"的限流。换网即换环境，应给予新的接管机会；否则一次
    # 故障会在后续所有 WiFi/蜂窝切换中持续保持 system_failopen 永不恢复。
    # 若解析器确实损坏，新一轮最多仍只重试 2 次（resolver-exit 侧限流），
    # 不会形成无界循环。
    *default*|*wlan*|*rmnet*|*ccmni*|*wwan*|*tailscale*|*xraytun*|*" tun"*|*"lookup 52"*|"inet "*)
      crashes=0; rm -f "$RUN_DIR/crash-stop" 2>/dev/null ;;
    *) return ;;
  esac
  if [ "$dirty" = 0 ]; then
    seq=$((seq+1))
    echo "$seq" > "$RUN_DIR/generation.tmp"
    mv "$RUN_DIR/generation.tmp" "$RUN_DIR/generation"
  fi
  [ "$dirty" -ge "$priority" ] || dirty=$priority
}
rm -f "$RUN_DIR/no-monitor" "$RUN_DIR/crash-stop"
start_monitor
if [ -x /system/bin/inotifyd ] && [ -x "$MODDIR/bin/settings-event.sh" ] && [ -d /data/system/users/0 ]; then
  /system/bin/inotifyd "$MODDIR/bin/settings-event.sh" /data/system/users/0:m 3>&- 2>>"$LOG_FILE" &
  observer=$!
  echo "$observer" > "$RUN_DIR/observer.pid"
fi
[ ! -p "$RUN_DIR/ready" ] || echo ready 1<>"$RUN_DIR/ready"
pdm_log "事件监听启动，空闲阻塞等待"
record_event pdm:apply
dispatch
while IFS= read -r event <&3; do
  [ ! -f "$DISABLED_FLAG" ] || exit 0
  record_event "$event"
  if [ -z "$worker" ] && [ "$dirty" != 0 ]; then
    # Debounce once after a real event. Drain a bounded batch using shell builtins.
    sleep 0.25
    left=256
    while [ "$left" -gt 0 ] && IFS= read -r -t 0.02 extra <&3; do
      record_event "$extra"
      left=$((left-1))
    done
    [ ! -f "$DISABLED_FLAG" ] || exit 0
    dispatch
  fi
done
