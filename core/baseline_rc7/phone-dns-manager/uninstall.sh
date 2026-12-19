#!/system/bin/sh
MODDIR=${0%/*}
if sh "$MODDIR/bin/power.sh" off; then
  rm -rf /data/adb/pdm/runtime
fi
