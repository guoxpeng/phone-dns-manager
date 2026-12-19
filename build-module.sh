#!/bin/sh
# build-module.sh — 从唯一源树生成 KernelSU 试验模块 ZIP（整改 C07）
# 用法: build-module.sh [MODULE_ID] [OUT_DIR]
#   · 所有占位符（@MODULE_ID@ / @PDM_ROOT@ / @PDM_CLI_PATH@ 等）在此统一替换；
#   · 源码树里的 webroot/app.js、bin/pdm-cli 等保持模板原样，不再手工 patch 两套；
#   · 若 build-android/pdm_daemon 存在则一并打包；否则明确说明"未含 ARM64 daemon"；
#   · 输出 SHA256SUMS 与 ZIP（每项权限正确：脚本/二进制 0755，其余 0644）。
set -u
ROOT=$(cd "$(dirname "$0")" && pwd)
MODULE_ID="${1:-pdm-v32-skel}"
DIST="${2:-$ROOT/dist}"
VERSION="${PDM_VERSION:-V3.2-rc11-slim}"
VERSION_CODE="${PDM_VERSION_CODE:-11}"
MOD_NAME="DNS 管家 V3.2"
MOD_DESC="精简极速版：仅勾选 App 走 VPN（自动防 DNS 污染 + 科学 WiFi VPN 网关 + 自动切断 Tailscale）"
case "$MODULE_ID" in
  *[!a-z0-9._-]*|'') echo "非法 MODULE_ID: $MODULE_ID" >&2; exit 2 ;;
esac
# 专属根：与 RC7 的 /data/adb/pdm 完全隔离（即使是正式 ID 也不共用）
case "$MODULE_ID" in
  pdm-*) PDM_ROOT="/data/adb/$MODULE_ID" ;;
  *)     PDM_ROOT="/data/adb/pdm-$MODULE_ID" ;;
esac

STAGE="$DIST/stage-$MODULE_ID"
rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/webroot" || exit 1

subst() {
  sed -e "s|@MODULE_ID@|$MODULE_ID|g" \
      -e "s|@MODULE_NAME@|$MOD_NAME|g" \
      -e "s|@MODULE_VERSION@|$VERSION|g" \
      -e "s|@MODULE_VERSION_CODE@|$VERSION_CODE|g" \
      -e "s|@MODULE_DESC@|$MOD_DESC|g" \
      -e "s|@PDM_ROOT@|$PDM_ROOT|g" \
      -e "s|@PDM_CLI_PATH@|/data/adb/modules/$MODULE_ID/bin/pdm-cli|g" \
      "$1" | tr -d '\r' > "$2"
}

subst "$ROOT/module/module.prop.in" "$STAGE/module.prop" || exit 1
for f in service.sh action.sh uninstall.sh; do
  subst "$ROOT/module/$f" "$STAGE/$f" || exit 1
  chmod 755 "$STAGE/$f"
done
subst "$ROOT/bin/pdm-cli" "$STAGE/bin/pdm-cli" || exit 1
chmod 755 "$STAGE/bin/pdm-cli"
for f in app.js index.html style.css appnames.js icon.svg; do
  subst "$ROOT/webroot/$f" "$STAGE/webroot/$f" || exit 1
  chmod 644 "$STAGE/webroot/$f"
done

DAEMON_INCLUDED="no"
if [ -f "$ROOT/build-android/pdm_daemon" ]; then
  cp "$ROOT/build-android/pdm_daemon" "$STAGE/bin/pdm_daemon"
  chmod 755 "$STAGE/bin/pdm_daemon"
  DAEMON_INCLUDED="yes"
fi

# 源树与产物哈希（用 while-read 而非 xargs：避免大环境变量在 MSYS 下报 environment too large）
{
  echo "module_id: $MODULE_ID"
  echo "pdm_root: $PDM_ROOT"
  echo "version: $VERSION ($VERSION_CODE)"
  echo "daemon_included: $DAEMON_INCLUDED"
  echo "built_at: $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)"
  echo "source_tree_sha256:"
  find "$ROOT/src" "$ROOT/bin" "$ROOT/module" "$ROOT/webroot" -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done | sha256sum
} > "$STAGE/MODULE_BUILD_INFO.txt"

# 文件清单 + SHA256SUMS（相对路径；用 python 生成 "hash␣␣path" 标准格式，
# 避免 Git Bash 的 sha256sum 输出带 `*` 前缀导致设备 toybox sha256sum -c 不认识）
PY_BIN=python3
command -v python3 >/dev/null 2>&1 || PY_BIN=python
command -v "$PY_BIN" >/dev/null 2>&1 || { echo "缺少 python3/python，无法打 zip" >&2; exit 2; }
"$PY_BIN" - "$STAGE" <<'PY'
import hashlib, os, sys
stage = sys.argv[1]
rows = []
for base, _, files in os.walk(stage):
    for f in files:
        p = os.path.join(base, f)
        rel = os.path.relpath(p, stage).replace(os.sep, "/")
        if rel == "SHA256SUMS":
            continue
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        rows.append((rel, h))
rows.sort()
with open(os.path.join(stage, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as out:
    for rel, h in rows:
        out.write(f"{h}  {rel}\n")
print("SHA256SUMS entries:", len(rows))
PY

OUTZIP="$DIST/${MODULE_ID}-${VERSION}.zip"
"$PY_BIN" - "$STAGE" "$OUTZIP" <<'PY'
import os, sys, zipfile
stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for base, _, files in os.walk(stage):
        for f in sorted(files):
            p = os.path.join(base, f)
            rel = os.path.relpath(p, stage).replace(os.sep, "/")
            zi = zipfile.ZipInfo(rel, date_time=(2026, 12, 19, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if (rel.endswith(".sh") or rel in ("bin/pdm-cli", "bin/pdm_daemon")) else 0o644
            zi.external_attr = (mode & 0xFFFF) << 16
            zi.create_system = 3
            with open(p, "rb") as fh:
                z.writestr(zi, fh.read())
print("ZIP:", out)
PY
echo "ZIP_SHA256: $(sha256sum "$OUTZIP" | awk '{print $1}')"
echo "DAEMON_INCLUDED: $DAEMON_INCLUDED"
echo "FILES:"
( cd "$STAGE" && cat SHA256SUMS )
