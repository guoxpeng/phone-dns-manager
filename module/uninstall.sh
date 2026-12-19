#!/system/bin/sh
# uninstall.sh — @MODULE_ID@ 卸载/移除时的精准清理（整改 C05）
#
# 顺序：先请求协调器安全停止（含尝试恢复 owned lease）→ 校验进程身份 → SIGTERM → 清理自有文件。
# 绝不：先 kill 后发恢复、全局 flush、删除共享目录 /data/adb/pdm、触碰其他模块或外部 VPN。
# 只清理本模块专属根 @PDM_ROOT@ 下的 run/ 标记；保留 logs/ 与 backup/ 供人工核对。

MODDIR=${0%/*}
PDM_ROOT="@PDM_ROOT@"
DAEMON="$MODDIR/bin/pdm_daemon"
CLI="$MODDIR/bin/pdm-cli"
PIDF="$PDM_ROOT/run/daemon.pid"

# 1) 先通过已认证 socket 请求（cli 走 SO_PEERCRED），任何失败不阻断，仅记录
if [ -f "$CLI" ]; then
  sh "$CLI" vpn restore >/dev/null 2>&1 || :
  sh "$CLI" shutdown >/dev/null 2>&1 || :
fi

# 2) 优雅等待退出（最多 3 秒），再核对 PID 身份后发 SIGTERM
P_PID=""
[ -f "$PIDF" ] && P_PID=$(cat "$PIDF" 2>/dev/null | tr -d ' \r\n')
case "$P_PID" in ''|*[!0-9]*) P_PID="" ;; esac

if [ -n "$P_PID" ] && [ -d "/proc/$P_PID" ]; then
  i=0
  while [ -d "/proc/$P_PID" ] && [ "$i" -lt 3 ]; do sleep 1; i=$((i + 1)); done
  if [ -d "/proc/$P_PID" ]; then
    # 身份核对：/proc/pid/exe 或 argv0 必须精确等于本模块 daemon 路径
    EXE=$(readlink "/proc/$P_PID/exe" 2>/dev/null)
    ARG0=$(tr '\0' '\n' < "/proc/$P_PID/cmdline" 2>/dev/null | head -1)
    if [ "$EXE" = "$DAEMON" ] || [ "$ARG0" = "$DAEMON" ]; then
      kill -TERM "$P_PID" 2>/dev/null
      j=0
      while [ -d "/proc/$P_PID" ] && [ "$j" -lt 3 ]; do sleep 1; j=$((j + 1)); done
      if [ -d "/proc/$P_PID" ]; then
        echo "pdm_daemon($P_PID) 未在等待窗口内退出，请人工核查；未强制删除其 socket"
      else
        echo "pdm_daemon($P_PID) 已安全退出"
      fi
    else
      echo "PID 文件指向其他进程（exe/argv0 不匹配），未发送信号"
    fi
  fi
fi

# 3) 仅清理本模块专属根下的运行期文件（保留 logs/、backup/、config.json）
rm -f "$PIDF" "$PDM_ROOT/run/pdm.sock" "$PDM_ROOT/run/pdm.sock.lock" 2>/dev/null

echo "@MODULE_ID@ 已卸载清理：仅移除 socket/pid/lock。未触碰 RC7（/data/adb/pdm）、其他模块、系统路由防火墙或外部 VPN。"
echo "若曾启用自动切断且未确认恢复，请到 VPN 管理器人工核对。"
