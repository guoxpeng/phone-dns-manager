#!/bin/sh
# build-android.sh — Android NDK ARM64 (aarch64) 构建 pdm_daemon
# 依赖：Android NDK（ANDROID_NDK_HOME / ANDROID_NDK_ROOT / ANDROID_NDK 或常见路径）
# 产物：build-android/pdm_daemon（ELF AArch64） + BUILD_INFO.txt（ABI/API/编译器/哈希）
# 缺失 NDK 时明确退出 2，不生成任何假产物。
set -u
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT="$ROOT/build-android"
API="${ANDROID_API:-30}"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_NDK:-}}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  NDK=""
  for d in \
    /d/android-ndk* /opt/android-ndk* /usr/local/android-ndk* \
    "$HOME/Android/Sdk/ndk/"* \
    /c/Users/*/AppData/Local/Android/Sdk/ndk/* \
    /c/Users/laogu/WorkBuddy/_ndk/* ; do
    if [ -d "$d" ] && [ -d "$d/toolchains/llvm/prebuilt" ]; then NDK="$d"; break; fi
  done
fi
if [ -z "$NDK" ]; then
  echo "ANDROID BUILD BLOCKED: 未找到 Android NDK（可设 ANDROID_NDK_HOME）" >&2
  exit 2
fi

PRE="$(ls -d "$NDK"/toolchains/llvm/prebuilt/* 2>/dev/null | head -1)"
CXX="$PRE/bin/aarch64-linux-android${API}-clang++"
if [ ! -x "$CXX" ]; then
  echo "ANDROID BUILD BLOCKED: 未找到 $CXX" >&2
  exit 2
fi

mkdir -p "$OUT"
INC="-I$ROOT/src -I$ROOT/core/include"

echo "== NDK: $NDK (API=$API)"
echo "== CXX: $CXX"
"$CXX" -std=c++17 -Os -s -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -fPIE -pie -Wall -Wextra -Wpedantic -Werror -pthread \
  -static-libstdc++ $INC "$ROOT/src/pdm_daemon.cpp" -o "$OUT/pdm_daemon" || exit 1

# 验证 ELF 头（AArch64）
READELF="$(ls "$PRE/bin/llvm-readelf" 2>/dev/null | head -1)"
{
  echo "build_time: $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)"
  echo "ndk: $NDK"
  echo "api: $API"
  echo "compiler: $CXX"
  "$CXX" --version 2>&1 | head -2
  echo "flags: -std=c++17 -O2 -fPIE -pie -Wall -Wextra -Wpedantic -Werror -pthread -static-libstdc++"
  echo "artifact:"
  sha256sum "$OUT/pdm_daemon"
  if [ -n "$READELF" ]; then echo "readelf_header:"; "$READELF" -h "$OUT/pdm_daemon" | grep -E "Class:|Machine:|Type:"; fi
} > "$OUT/BUILD_INFO.txt" 2>/dev/null
cat "$OUT/BUILD_INFO.txt" 2>/dev/null || true
exit 0
