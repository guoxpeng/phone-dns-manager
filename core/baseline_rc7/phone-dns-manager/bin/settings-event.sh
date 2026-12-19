#!/system/bin/sh
# Called by inotifyd only when Android atomically replaces a settings file.
case "$3" in settings_global.xml|settings_secure.xml) ;; *) exit 0 ;; esac
MODDIR=${0%/bin/*}
. "$MODDIR/lib/common.sh"
[ ! -f "$DISABLED_FLAG" ] && [ -p "$WAKE_FIFO" ] || exit 0
key="$(settings get global multi_sim_data_call)|$(settings get global private_dns_mode)|$(settings get secure always_on_vpn_lockdown)"
[ "$key" != "$(cat "$RUN_DIR/settings.key" 2>/dev/null)" ] || exit 0
notify_loop settings