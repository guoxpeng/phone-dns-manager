#!/system/bin/sh
# action.sh -- KernelSU 管理器快捷按钮：快速切换总开关并打印当前真实状态
MODDIR=${0%/*}
echo "=== 手机DNS管家 (Phone DNS Manager Next) ==="
sh "$MODDIR/bin/power.sh" toggle
sh "$MODDIR/bin/pdm-ctl" status
