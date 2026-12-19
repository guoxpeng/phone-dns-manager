#!/bin/sh
# build-host.sh — 主机构建与测试（单元测试跨平台；pdm_daemon 仅 POSIX 平台）
# 不生成任何"假产物"：编译器缺失时明确退出 2。
set -u
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT="$ROOT/build-host"
mkdir -p "$OUT"
OS=$(uname -s 2>/dev/null || echo unknown)
WIN=0
case "$OS" in MINGW*|MSYS*|CYGWIN*|Windows_NT) WIN=1 ;; esac
BINEXT=""
[ "$WIN" = "1" ] && BINEXT=".exe"

CXXBIN="${CXX:-}"
if [ -z "$CXXBIN" ]; then
  for c in g++ clang++ c++; do
    if command -v "$c" >/dev/null 2>&1; then CXXBIN="$c"; break; fi
  done
fi
if [ -z "$CXXBIN" ] && command -v zig >/dev/null 2>&1; then CXXBIN="zig c++"; fi
if [ -z "$CXXBIN" ]; then
  echo "HOST BUILD BLOCKED: 未找到 C++17 编译器（g++/clang++/zig）。未生成任何产物。" >&2
  exit 2
fi

if [ "$CXXBIN" = "zig c++" ] && printf '%s' "$ROOT" | LC_ALL=C grep -q '[^ -~]'; then
  echo "HOST BUILD WARN: zig 在含非 ASCII 的路径下可能 AccessDenied；请复制到纯 ASCII 路径运行" >&2
fi

INC="-I$ROOT/src -I$ROOT/core/include"
CORE_SRC="$ROOT/core/src/core.cpp $ROOT/core/src/coordinator.cpp $ROOT/core/src/transaction.cpp $ROOT/core/src/vpn_link.cpp"

echo "== compiler: $CXXBIN"
$CXXBIN --version 2>&1 | head -1 || true

if [ "$WIN" = "0" ]; then
  echo "== build unit tests"
  $CXXBIN -std=c++17 -O1 -pthread -Wall -Wextra -Wpedantic -Werror $INC \
    $CORE_SRC "$ROOT/tests/unit_tests.cpp" -o "$OUT/pdm_unit_tests$BINEXT" || exit 1
else
  echo "== build unit tests (Windows host)"
  $CXXBIN -std=c++17 -O1 -Wall -Wextra -Wpedantic -Werror $INC \
    $CORE_SRC "$ROOT/tests/unit_tests.cpp" -o "$OUT/pdm_unit_tests$BINEXT" || exit 1
fi

echo "== run unit tests"
"$OUT/pdm_unit_tests$BINEXT" || exit 1

if [ "$WIN" = "0" ]; then
  echo "== build daemon (POSIX host)"
  $CXXBIN -std=c++17 -O2 -pthread -Wall -Wextra -Wpedantic -Werror $INC \
    "$ROOT/src/pdm_daemon.cpp" $CORE_SRC -o "$OUT/pdm_daemon" || exit 1
else
  echo "== skip daemon build on Windows host (POSIX-only source; 需 Linux 主机或 Android NDK)"
fi

{
  echo "build_time: $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)"
  echo "os: $OS"
  echo "compiler: $CXXBIN"
  $CXXBIN --version 2>&1 | head -3
  echo "flags: -std=c++17 -O1/-O2 -Wall -Wextra -Wpedantic -Werror (-pthread on POSIX)"
  echo "source_digest:"
  find "$ROOT/src" "$ROOT/core/src" "$ROOT/core/include" "$ROOT/tests" -type f 2>/dev/null | LC_ALL=C sort | while read -r f; do sha256sum "$f"; done | sha256sum
  echo "artifacts:"
  for b in "$OUT/pdm_unit_tests$BINEXT" "$OUT/pdm_daemon"; do
    [ -f "$b" ] && sha256sum "$b"
  done
} > "$OUT/BUILD_INFO.txt" 2>/dev/null
cat "$OUT/BUILD_INFO.txt" 2>/dev/null || true
exit 0
