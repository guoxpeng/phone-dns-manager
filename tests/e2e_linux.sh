#!/bin/sh
# e2e_linux.sh — Socket 端到端测试驱动（Linux/POSIX 主机；需已通过 build-host.sh 编译 daemon）
# 测试: 启动 daemon（临时 0700 目录）→ python3 e2e_socket_tests.py → 优雅退出（SIGTERM）验证。
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DAEMON="$ROOT/build-host/pdm_daemon"
[ -x "$DAEMON" ] || { echo "缺少 build-host/pdm_daemon，请先在 Linux 主机运行 build-host.sh" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "缺少 python3（e2e 客户端脚本需要）" >&2; exit 2; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pdm_e2e.XXXXXX") || exit 2
chmod 700 "$TMP"
mkdir -p "$TMP/run" && chmod 700 "$TMP/run"
SOCK="$TMP/run/pdm.sock"
CFG="$TMP/config.json"

cleanup() {
  if [ -n "${DPID:-}" ] && kill -0 "$DPID" 2>/dev/null; then kill -TERM "$DPID" 2>/dev/null || :; fi
  rm -rf "$TMP"
}
trap cleanup EXIT

"$DAEMON" "$SOCK" "$CFG" &
DPID=$!
# 等待 socket 就绪（有限 5s）
i=0
while [ ! -S "$SOCK" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if [ ! -S "$SOCK" ]; then
  echo "daemon 未创建 socket" >&2
  exit 2
fi

python3 "$ROOT/tests/e2e_socket_tests.py" "$SOCK" "$DAEMON" "$TMP"
PY_RC=$?

# 优雅退出验证：SIGTERM → 退出码 0 且 socket 清理
kill -TERM "$DPID" 2>/dev/null
wait "$DPID"; D_RC=$?
if [ "$D_RC" = "0" ] && [ ! -e "$SOCK" ]; then
  echo "E2E graceful SIGTERM cleanup: PASS"
else
  echo "E2E graceful SIGTERM cleanup: FAIL (rc=$D_RC sock_exists=$([ -e "$SOCK" ] && echo 1 || echo 0))"
  [ "$PY_RC" = "0" ] && PY_RC=1
fi
exit $PY_RC
