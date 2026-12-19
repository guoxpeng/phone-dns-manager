#!/system/bin/sh
# action.sh — KernelSU 模块快捷按钮（只读展示 + 迁移预览；不直接改任何状态/规则）
MODDIR=${0%/*}
PDM_ROOT="@PDM_ROOT@"
CLI="$MODDIR/bin/pdm-cli"

echo "=== DNS 管家 @MODULE_ID@（骨架·审核版） ==="
echo "本模块根目录：$PDM_ROOT"
echo
if [ -f "$CLI" ]; then
  sh "$CLI" status 2>&1 || echo "（核心未运行或 socket 不存在）"
  echo
  sh "$CLI" diag 2>&1 || true
else
  echo "pdm-cli 缺失"
fi
echo
echo "--- 旧 RC7 备份（仅本模块 backup/ 下，只读预览） ---"
LATEST=$(ls -1t "$PDM_ROOT"/backup/rc7-before-v32-*.tar.gz 2>/dev/null | head -1)
if [ -n "$LATEST" ]; then
  echo "备份: $LATEST ($(wc -c < "$LATEST" | tr -d ' ') bytes)"
  echo "迁移需用户明确确认；当前版本不自动迁移任何旧配置。"
else
  echo "无旧 RC7 备份"
fi
