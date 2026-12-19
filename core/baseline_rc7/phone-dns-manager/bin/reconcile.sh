#!/system/bin/sh
MODDIR=${0%/bin/*}
for part in common probe firewall dns policy; do . "$MODDIR/lib/$part.sh"; done
GEN=$1
trap 'release_lock "$APPLY_LOCK"' EXIT
trap 'exit 1' TERM INT
# 回摆防护：仅针对内核网络事件（dirty=1，如走动/Wi-Fi 波动引起的
# link/addr/route 事件）。配置变更(2)与规则被删(3)必须真实重建，不参与回摆判定。
# 判定只依据"探测到的真实网络状态"：若当前上行链路指纹与规则已生效时的
# 指纹一致，说明网络其实没变（波动回摆），跳过 flush/重装 4138 条路由。
# 不依赖任何时间阈值或循环探测。
if [ "$2" = 1 ] && [ -s "$RUN_DIR/applied.uplink" ]; then
  probe_all
  _now_ctx=$(uplink_fp)
  _applied_ctx=$(cat "$RUN_DIR/applied.uplink" 2>/dev/null)
  if [ "$_now_ctx" = "$_applied_ctx" ]; then
    # 真实网络状态未变且规则健康：跳过重建。除 smart 健康外还需三重校验：
    # 1) VPN/system 应用规则完整性——power on 竞态（初始化 reconcile 被后续
    #    事件打断 return75）会导致 rule9480 缺失，网络指纹没变会被误判回摆
    #    而永久跳过。期望值口径与 app_default_apply 完全一致：
    #    - mode=system 恒占用9480（goto9591）；
    #    - mode=vpn 仅在出口可确认（隧道或旁路由 default 存在）时占用；
    #    - 按 uid 计数（多用户/分身应用一个包产生多条规则）。
    # 2) always_on_vpn_lockdown 变化——该值不在探测指纹里，若不比对，
    #    系统锁定 VPN 的变更会被回摆跳过（settings 事件是 priority1）。
    _exit_ok=0
    if { [ "$VPN_CORE" = shellscaled ] && iprt -4 route show table 52 default 2>/dev/null | grep -q '^default dev tailscale0'; } ||
       { [ "${GW_MAP_ACTIVE:-0}" = 1 ] && iprt -4 route show table 1617 default 2>/dev/null | grep -q '^default'; }; then
      _exit_ok=1
    fi
    _vpn_expect=$(awk -v e="$_exit_ok" 'NR==FNR{m[$1]=$2;next} ($1 in m)&&((m[$1]=="system")||(e==1&&m[$1]=="vpn")){print $1}' \
      "$APP_MODES" "$DIRECT_APPS_FILE" 2>/dev/null | while read -r _p; do resolve_pkg_uids "$_p" 2>/dev/null; done | wc -l)
    _vpn_actual=$(ip -4 rule show pref 9480 2>/dev/null | wc -l)
    _kl_now=$(settings get secure always_on_vpn_lockdown 2>/dev/null)
    _kl_was=$(awk -F'|' '{print $3}' "$RUN_DIR/settings.key" 2>/dev/null)
    if [ ! -f "$RUN_DIR/smart.owner" ] || { smart_healthy && [ "$(ip -4 rule show pref 9591 lookup 1616 | wc -l)" -eq "$(wc -l < "$RUN_DIR/smart.dns" 2>/dev/null || echo 0)" ] && [ "${_vpn_expect:-0}" -eq "${_vpn_actual:-0}" ] && [ "$_kl_now" = "$_kl_was" ]; }; then
      printf '%s 网络波动回摆（真实状态未变），跳过重建\n' "$(date '+%m-%d %H:%M:%S')" >> "$LOG_FILE"
      exit 0
    fi
  fi
fi

# 指纹只含网络上下文，不含规则实际健康；规则被外部 flush 而网络未变时，
# 指纹相同会直接 early return，模块永不自愈。每次事件做廉价只读体检，
# P2 分流规则损坏即强制全量重建（P1/P3 无 smart.owner，不体检，避免误伤）。
if { [ "$2" = 3 ] || [ -f "$RUN_DIR/smart.owner" ]; } &&
   { ! smart_healthy ||
     [ "$(ip -4 rule show pref 9591 lookup 1616 | wc -l)" -ne "$(wc -l < "$RUN_DIR/smart.dns" 2>/dev/null || echo 0)" ]; }; then rm -f "$FP_FILE"; fi
case "$2" in 2) policy_reconcile 1 ;; *) policy_reconcile 0 ;; esac
