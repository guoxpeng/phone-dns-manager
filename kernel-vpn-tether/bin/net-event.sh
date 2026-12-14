#!/system/bin/sh
# net-event.sh -- KVT 网络事件触发器 (v7.40)
# 职责: 只监听、只记录, 不做决策、不改任何规则。
#   ip monitor 占用一条 netlink socket, 空闲时几乎不耗 CPU, 不轮询。
# 产出:
#   /data/adb/kvt-net.trigger  最近一次"相关变化"的 unix 时间戳(主循环据此立刻反应)
#   /data/adb/kvt-net.events   最近 300 条事件(排障用)
M=/data/adb/modules/kernel-vpn-tether
TRIG=/data/adb/kvt-net.trigger
EV=/data/adb/kvt-net.events
LOG=/data/adb/kvt.log
LOCK=/data/adb/kvt-net.lock

# ---- 单实例锁(PID 复用防护) ----
if ! mkdir "$LOCK" 2>/dev/null; then
  _lp=$(cat "$LOCK/pid" 2>/dev/null)
  _alive=0
  if [ -n "$_lp" ] && [ -d "/proc/$_lp" ] && \
     tr '\0' ' ' < "/proc/$_lp/cmdline" 2>/dev/null | grep -q 'net-event.sh'; then
    _alive=1
  fi
  [ "$_alive" = "1" ] && exit 0
  # 抢锁前先等 1 秒: 抢先者可能刚 mkdir、还没写 pid, 直接抢会出两个实例(实测过)
  rm -rf "$LOCK"
  sleep 1
  if ! mkdir "$LOCK" 2>/dev/null; then
    _p2=$(cat "$LOCK/pid" 2>/dev/null)
    if [ -n "$_p2" ] && [ -d "/proc/$_p2" ] && \
       tr '\0' ' ' < "/proc/$_p2/cmdline" 2>/dev/null | grep -q 'net-event.sh'; then
      exit 0
    fi
    rm -rf "$LOCK"; mkdir "$LOCK" 2>/dev/null || exit 0
  fi
fi
echo $$ > "$LOCK/pid" 2>/dev/null
trap '[ "$(cat "$LOCK/pid" 2>/dev/null)" = "$$" ] && rm -rf "$LOCK" 2>/dev/null' EXIT

printf '%s\n' "$(date +%s)" > "$TRIG" 2>/dev/null

# v7.40.1 清幽灵写手: 父进程被 kill -9 后, `ip monitor | _handled` 的子 shell
#   会变成孤儿继续写事件(实测出现过 2 个写手, 同一条事件写两遍)。
#   只杀真正的 net-event.sh 外壳, 且不是自己、不是自己的父进程。
for _q in $(ps -A -o PID,PPID,ARGS 2>/dev/null | awk -v me="$$" -v pa="$PPID" \
   '/bin\/net-event\.sh/ {if ($1!=me && $1!=pa && $2!=me) print $1}'); do
  kill -9 "$_q" 2>/dev/null
done

printf '%s 事件触发器启动 pid=%s\n' "$(date '+%m-%d %H:%M:%S')" "$$" >> "$LOG" 2>/dev/null

_handled() {
  _last=0
  _prev=""
  _n=0
  while read -r line; do
    # 只关心会影响出口/隧道的事件, 其它(邻居老化等)忽略, 避免主循环被无谓触发
    case "$line" in
      *tailscale*|*netproxy*|*xraytun*|*tun[0-9]*|*linkdown*|*linkup*|*"default"*) ;;
      *) continue ;;
    esac
    # 同一行连着来(两个写手/重复上报)只记一次
    [ "$line" = "$_prev" ] && continue
    _prev="$line"
    _now=$(date +%s)
    # 每条都记日志(排障用), 但触发标记每秒最多写一次(避免同一秒内刷爆)
    printf '%s %s\n' "$_now" "$line" >> "$EV" 2>/dev/null
    [ "$_now" = "$_last" ] || printf '%s\n' "$_now" > "$TRIG" 2>/dev/null
    _last=$_now
    # v7.40.1 原来每条事件都跑 tail+mv(2 次 fork)。WiFi 重连时事件成百上千条,
    #   实测会白烧 CPU。改成每 50 条裁一次。
    _n=$((_n+1))
    if [ $((_n % 50)) -eq 0 ]; then
      tail -n 300 "$EV" > "$EV.tmp" 2>/dev/null && mv -f "$EV.tmp" "$EV" 2>/dev/null
    fi
  done
}

while :; do
  ip monitor link route address rule 2>/dev/null | _handled
  # ip monitor 退出(内核/权限异常) → 记一条再重启, 不留盲窗
  printf '%s net-event: ip monitor 退出, 2 秒后重启\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG" 2>/dev/null
  sleep 2
done
