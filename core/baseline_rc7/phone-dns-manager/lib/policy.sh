#!/system/bin/sh
# lib/policy.sh -- 4 级状态机大脑（接入国外 SIM 识别、实测 VPN IPv6 路由、安全纯文本状态落盘）

write_status() {
  ensure_dirs
  _tmp="$STATUS_FILE.tmp.$$"
  {
    printf 'STATE=%s\n' "$(sanitize_line "$CUR_STATE")"
    printf 'STATE_LABEL=%s\n' "$(sanitize_line "$CUR_LABEL")"
    printf 'REASON=%s\n' "$(sanitize_line "$CUR_REASON")"
    printf 'UPLINK_DEV=%s\n' "$(sanitize_line "$UPLINK_DEV")"
    printf 'UPLINK_GW=%s\n' "$(sanitize_line "$UPLINK_GW")"
    printf 'UPLINK_TYPE=%s\n' "$(sanitize_line "$UPLINK_TYPE")"
    printf 'WIFI_SSID=%s\n' "$(sanitize_line "$WIFI_SSID")"
    printf 'IS_HOME_WIFI=%s\n' "${IS_HOME_WIFI:-0}"
    printf 'HOME_WIFI_VPN=%s\n' "${HOME_WIFI_VPN:-0}"
    printf 'GW_MAP_ACTIVE=%s\n' "${GW_MAP_ACTIVE:-0}"
    printf 'CN_GW=%s\n' "$(sanitize_line "${CN_GW:-}")"
    printf 'VPN_GW=%s\n' "$(sanitize_line "${VPN_GW:-}")"
    printf 'ACTIVE_GW=%s\n' "$(sanitize_line "${ACTIVE_GW:-}")"
    printf 'IS_CAPTIVE=%s\n' "${IS_CAPTIVE:-0}"
    printf 'SIM_MCCMNC=%s\n' "$(sanitize_line "$SIM_MCCMNC")"
    printf 'SIM_REGION=%s\n' "$(sanitize_line "$SIM_REGION")"
    printf 'VPN_ACTIVE=%s\n' "${VPN_ACTIVE:-0}"
    printf 'VPN_CORE=%s\n' "$(sanitize_line "$VPN_CORE")"
    printf 'VPN_DEV=%s\n' "$(sanitize_line "$VPN_DEV")"
    printf 'VPN_IPV6_READY=%s\n' "${VPN_IPV6_READY:-0}"
    printf 'TS_ACTIVE=%s\n' "${TS_ACTIVE:-0}"
    printf 'DNS_UPSTREAM=%s\n' "$ACTIVE_DNS"
    printf 'DNS_MODE=%s\n' "$(sanitize_line "$CUR_DNS_MODE")"
    printf 'IPV6_MODE=%s\n' "$(sanitize_line "$CUR_IPV6_MODE")"
    printf 'WARN_DOUBLE_VPN=%s\n' "${WARN_DOUBLE_VPN:-0}"
    printf 'WARN_PRIVATE_DNS=%s\n' "${WARN_PRIVATE_DNS:-0}"
    printf 'PRIVATE_DNS_MODE=%s\n' "$(sanitize_line "$PRIVATE_DNS_MODE")"
    printf 'UPDATED_AT=%s\n' "$(date '+%m-%d %H:%M:%S')"
  } > "$_tmp"
  mv -f "$_tmp" "$STATUS_FILE"
}

# —— 指定家庭 WiFi（自带 VPN 出口）联动：连上后切断手机内核 VPN ——
# 双隧道并存时 tailscale 对软路由出口反复握手失败会拖累整机网络；
# 离开该 WiFi 后恢复，且只恢复本模块切断过的，不覆盖用户手动操作。
VPN_CUT_FLAG="$RUN_DIR/vpn-cut"

vpn_cut() {
  [ "$(cat "$VPN_CUT_SWITCH" 2>/dev/null || echo on)" = "off" ] && return 0
  if [ "$(cat "$KERNEL_VPN_INTENT" 2>/dev/null || echo on)" = "on" ]
  then
    [ "${GW_MAP_ACTIVE:-0}" = 1 ] || [ "${HOME_WIFI_VPN:-0}" = 1 ] || return 0
  fi
  [ "${VPN_ACTIVE:-0}" = "1" ] && [ "$VPN_CORE" = "shellscaled" ] || return 0
  [ -x /data/adb/ksu/bin/tailscale ] || return 0
  # down 在隧道握手风暴期间可能超时未生效：执行后验证 WantRunning，
  # 未停下就再试一次；只有确认停了才写标志（否则标志会挡住后续重切）。
  local _try=0
  while [ "$_try" -lt 2 ]; do
    timeout -k 2 10 /data/adb/ksu/bin/tailscale down >/dev/null 2>&1
    sleep 1
    /data/adb/ksu/bin/tailscale debug prefs 2>/dev/null | grep -q '"WantRunning": false' && break
    _try=$((_try + 1))
  done
  if /data/adb/ksu/bin/tailscale debug prefs 2>/dev/null | grep -q '"WantRunning": false'; then
    [ -f "$VPN_CUT_FLAG" ] || : > "$VPN_CUT_FLAG"
    pdm_log "家庭 WiFi 自带 VPN：已切断手机内核 VPN (tailscale down)"
  else
    pdm_log "家庭 WiFi 自带 VPN：切断内核 VPN 未生效，等待下次事件重试"
    VPN_LINK_FAILED=1
    rm -f "$FP_FILE" "$RUN_DIR/applied.uplink"
  fi
}

vpn_restore() {
  [ -f "$VPN_CUT_FLAG" ] || return 0
  [ -x /data/adb/ksu/bin/tailscale ] || return 0
  # 本构建的 up 要求显式列出全部非默认参数（exit-node 等），直接跑会报错；
  # 执行报错信息给出的完整命令，保留原 prefs（exit-node 等不丢失）。
  # 成功（WantRunning=true）才删标志；失败保留标志+置 VPN_LINK_FAILED，
  # 阻止固化指纹，下次事件重试（否则 up 失败一次就永不恢复）。
  _out=$(timeout -k 1 8 /data/adb/ksu/bin/tailscale up 2>&1)
  case "$_out" in
    *"requires mentioning"*)
_cmd=$(printf '%s\n' "$_out" | sed -n 's/^[[:space:]]*\(tailscale up .*\)$/\1/p' | head -n1)
[ -n "$_cmd" ] && timeout -k 1 8 sh -c "$(printf '%s' "$_cmd" | sed 's|^tailscale |/data/adb/ksu/bin/tailscale |')" >/dev/null 2>&1 ;;
  esac
  if /data/adb/ksu/bin/tailscale debug prefs 2>/dev/null | grep -q '"WantRunning": true'; then
    rm -f "$VPN_CUT_FLAG"
    pdm_log "离开家庭 WiFi：恢复手机内核 VPN (tailscale up)"
  else
    pdm_log "离开家庭 WiFi：恢复内核 VPN 未生效，保留标志待下次重试"
    VPN_LINK_FAILED=1
    rm -f "$FP_FILE" "$RUN_DIR/applied.uplink"
  fi
}

# 网络切换（WiFi↔流量）后 tailscale 自动重建隧道路径要 20-30s，期间
# 白名单应用无法翻墙。主动 down+up（带完整参数，与 vpn_restore 同逻辑）
# 可在约 1s 内恢复。仅内核隧道常开时执行。
kernel_vpn_reconnect() {
  [ -x /data/adb/ksu/bin/tailscale ] || return 0
  [ "$(cat "$KERNEL_VPN_INTENT" 2>/dev/null || echo on)" = "on" ] || return 0
  [ "${VPN_ACTIVE:-0}" = "1" ] && [ "$VPN_CORE" = "shellscaled" ] || return 0
  timeout -k 1 4 /data/adb/ksu/bin/tailscale down >/dev/null 2>&1
  _out=$(timeout -k 1 6 /data/adb/ksu/bin/tailscale up 2>&1)
  case "$_out" in *"requires mentioning"*)
    _cmd=$(printf '%s\n' "$_out" | sed -n 's/^[[:space:]]*\(tailscale up .*\)$/\1/p' | head -n1)
    [ -n "$_cmd" ] && timeout -k 1 6 sh -c "$(printf '%s' "$_cmd" | sed 's|^tailscale |/data/adb/ksu/bin/tailscale |')" >/dev/null 2>&1 ;;
  esac
  pdm_log "网络切换：主动重连内核 VPN（加速隧道恢复）"
}

policy_reconcile() {
  local _force="${1:-0}" _new_fp _old_fp _revision
  # VPN 联动（切断/恢复）失败时置1：阻止固化指纹，确保下次事件重试。
  # 否则 FP 被写回后 early return 会永久跳过重试（切断失败=双隧道黑洞
  # 持续；恢复失败=标志已删导致永不恢复）。
  VPN_LINK_FAILED=0

  acquire_lock "$APPLY_LOCK" "policy" 8 || {
    pdm_log "策略跳过: 已有任务执行中"
    return 1
  }

  _revision=$(config_revision)
  load_config

  # ---- P0：总开关关闭（含出国模式）----
  if [ -f "$DISABLED_FLAG" ]; then
    dns_stop_chinadns
    home_clear
    fw_teardown_all
    vpn_restore
    rm -f "$FP_FILE" "$RUN_DIR/applied.uplink"
    CUR_STATE="P0"
    CUR_LABEL="已关闭"
    CUR_REASON="总开关关闭"
    CUR_DNS_MODE="system"
    CUR_IPV6_MODE="system"
    WARN_DOUBLE_VPN="0"
    WARN_PRIVATE_DNS="0"
    UPLINK_DEV=""; UPLINK_GW=""; UPLINK_TYPE="none"; WIFI_SSID=""
    IS_HOME_WIFI="0"; HOME_WIFI_VPN="0"; GW_MAP_ACTIVE="0"; CN_GW=""; VPN_GW=""; ACTIVE_GW=""; IS_CAPTIVE="0"; SIM_MCCMNC=""; SIM_REGION="unknown"
    VPN_ACTIVE="0"; VPN_CORE="none"; VPN_DEV=""; VPN_IPV6_READY="0"; TS_ACTIVE="0"; PRIVATE_DNS_MODE=""
    write_status
    release_lock "$APPLY_LOCK"
    return 0
  fi

  fresh || { release_lock "$APPLY_LOCK"; return 75; }
  probe_all

  if [ -f "$DISABLED_FLAG" ] || [ "$_revision" != "$(config_revision)" ]; then
    release_lock "$APPLY_LOCK"
    return 0
  fi

  WARN_DOUBLE_VPN="0"
  WARN_PRIVATE_DNS="0"
  case "$PRIVATE_DNS_MODE" in
    hostname|opportunistic) WARN_PRIVATE_DNS="1" ;;
  esac

  # ---- 4 级状态判定（纳入国外默认 SIM 与实测 VPN IPv6 路由）----
  local _lockdown
  _lockdown=$(settings get secure always_on_vpn_lockdown 2>/dev/null)
  printf "%s|%s|%s" "$SUB_ID" "$PRIVATE_DNS_MODE" "$_lockdown" > "$RUN_DIR/settings.key"
  NODE_ID=
  if [ -s "$HOME_PIN" ]; then NODE_ID=$(home_id); fi
  local _new_context _dns_revision home_path=none
  if [ -s "$HOME_PIN" ]; then
    if home_default_ready; then home_path=available; else home_path=missing; fi
  fi
  HOME_DNS_ACTIVE=0
  HOME_DNS_ROUTER=
  if [ -s "$HOME_PIN" ] && [ "$NODE_ID" = "$(cat "$HOME_PIN")" ] && [ -f "$HOME_DNS" ] && home_observing; then
    HOME_DNS_ACTIVE=1
    HOME_DNS_ROUTER=$(cat "$HOME_RESOLVER" 2>/dev/null)
    [ -n "$HOME_DNS_ROUTER" ] || HOME_DNS_ROUTER=$(cat "$HOME_DNS")
    if valid_upstreams domestic "$HOME_DNS_ROUTER"; then
TRUST_DNS="udp://$HOME_DNS_ROUTER#15353"
    else
HOME_DNS_ROUTER=
    fi
  fi
  _dns_revision=$( { echo "$TRUST_DNS|$CHINA_DNS|$CHINADNS_PORT|$DNS_DOH_FALLBACK|$HOME_DNS_ACTIVE"; [ ! -f "$CUSTOM_DOMAINS_FILE" ] || cksum < "$CUSTOM_DOMAINS_FILE"; } | cksum )

  _new_context=$(printf '%s' "$UPLINK_DEV|$UPLINK_GW|$UPLINK_ADDRS|$WIFI_SSID|$WIFI_BSSID|$IS_HOME_WIFI|$HOME_WIFI_VPN|$SUB_ID|$SIM_SLOT|$SIM_REGION|$ROAMING|$IS_CAPTIVE|$VPN_CORE|$VPN_DEV|$VPN_IPV6_READY|$PRIVATE_DNS_MODE|$_lockdown|$NODE_ID|$home_path|$(cat "$RUN_DIR/ipn.pid" 2>/dev/null)|$_revision|$(test -f "$RUN_DIR/no-monitor" && echo offline)|$(test -f "$RUN_DIR/crash-stop" && echo stop)" | cksum)
  if { [ ! -s "$HOME_PIN" ] || home_rules_ready; } && [ "$_force" = 0 ] && [ "$_new_context" = "$(cat "$FP_FILE" 2>/dev/null)" ]; then
    release_lock "$APPLY_LOCK"; return 0
  fi
  if [ "$IS_HOME_WIFI" = 1 ] && [ "${HOME_WIFI_VPN:-0}" = 1 ]; then
    CUR_STATE="P1"
    CUR_LABEL="家庭 WiFi"
    CUR_REASON="软路由自带 VPN，已交还"
    [ "$VPN_ACTIVE" = "1" ] && WARN_DOUBLE_VPN="1"
    CUR_IPV6_MODE="reject_wan"
    CUR_DNS_MODE="router_native"
    if [ "$HOME_V6" = yes ] && ip -6 route show table "$UPLINK_DEV" default | grep -q "^default "; then CUR_IPV6_MODE=system; fi
  elif [ "$AMBIGUOUS" = 1 ] || [ "$UPLINK_TYPE" = none ] || [ -f "$RUN_DIR/no-monitor" ] ||
 { [ "$UPLINK_TYPE" = cell ] && [ "$SIM_REGION" = unknown ]; } ||
 { [ "$_lockdown" != 0 ] && [ "$_lockdown" != null ]; }; then
    CUR_STATE=P3; CUR_LABEL="保守模式"; CUR_REASON="网络不确定，暂不接管"
    CUR_DNS_MODE=system; CUR_IPV6_MODE=system
    # 内核隧道仍在运行时，公网 v6 不得绕过隧道直连（否则地区判定错误）。
    if [ "${VPN_ACTIVE:-0}" = "1" ]; then CUR_IPV6_MODE="reject_wan"; fi
    if [ "$AMBIGUOUS" = 1 ] || { [ "$UPLINK_TYPE" = none ] && [ "$(kv_get "$STATUS_FILE" IPV6_MODE)" = reject_wan ]; }; then CUR_IPV6_MODE=reject_wan; fi
  elif [ "$IS_CAPTIVE" = "1" ]; then
    CUR_STATE="P3"
    CUR_LABEL="公共 Wi-Fi 待认证放行"
    CUR_REASON="需网页登录，暂不接管"
    CUR_DNS_MODE="system"
    CUR_IPV6_MODE="system"
  elif [ "$UPLINK_TYPE" = "cell" ] && [ "$SIM_REGION" = "foreign" ]; then
    CUR_STATE="P3"
    CUR_LABEL="国外 SIM 蜂窝直连"
    CUR_REASON="国外 SIM，用当地网络"
    CUR_DNS_MODE="system"
    CUR_IPV6_MODE="system"
  elif [ "$VPN_ACTIVE" = "1" ] || [ "${GW_MAP_ACTIVE:-0}" = 1 ]; then
    CUR_STATE="P2"
    if [ "${GW_MAP_ACTIVE:-0}" = 1 ] && [ "$VPN_ACTIVE" != 1 ]; then
CUR_LABEL="白名单 VPN 分流"
CUR_REASON="VPN 应用走 $VPN_GW，其余直连"
    else
CUR_LABEL="手机 VPN 已连接"
CUR_REASON="国外走隧道，国内直连"
    fi
    # 双重校验：用户勾选支持 IPv6 且 实测 VPN 隧道确实具备 IPv6 默认路由，才放行 IPv6
    if [ "${VPN_HAS_IPV6:-0}" = "1" ] && [ "$VPN_IPV6_READY" = "1" ]; then
CUR_IPV6_MODE="allow"
    else
CUR_IPV6_MODE="reject_wan"
    fi
    # WiFi 与蜂窝保持一致：P2 必须套用 IPv6 防泄漏链。
    # 原实现用下行使 WiFi+VPN 降级为 system（不装链），导致应用以 wlan0
    # 公网 v6 直连境外、绕过隧道造成地区判定错误，故删除该降级。
    # 由 fw_ipv6_block_on 以 REJECT 秒回落 IPv4，蜂窝与 WiFi 行为一致。
    if [ -f "$RUN_DIR/crash-stop" ]; then
CUR_DNS_MODE=system_failopen
CUR_REASON="解析器多次退出，等待配置变更或手动重试"
    elif [ "$PRIVATE_DNS_MODE" = hostname ]; then
CUR_DNS_MODE="system_private_dns"
    elif [ "$VPN_CORE" = "magic_v2ray" ] && [ "${MAGIC_V2RAY_DNS_TAKEOVER:-0}" != "1" ]; then
CUR_DNS_MODE="vpn_native"
    else
CUR_DNS_MODE="chinadns"
    fi
  else
    CUR_STATE="P3"
    CUR_LABEL="系统原生网络"
    CUR_REASON="当前没有手机 VPN 出口，DNS 与 IPv6 由 Android 处理"
    CUR_DNS_MODE="system"
    CUR_IPV6_MODE="system"
  fi

  ACTIVE_DNS=
  _new_fp=$_new_context
  fresh || { release_lock "$APPLY_LOCK"; return 75; }
  rm -f "$FP_FILE"
  home_apply || pdm_log "家庭通道保护未完整应用，请查看状态"
  pdm_log "切换策略 -> $CUR_STATE ($CUR_LABEL) | 出口=${UPLINK_DEV:-none} | DNS=$CUR_DNS_MODE | IPv6=$CUR_IPV6_MODE"

  # 只要本模块曾切断过 VPN（标志存在），且当前不在「带 VPN 的 WiFi」
  # （gw-map 匹配 或 home-wifi VPN 标记），就恢复手机内核 VPN。
  # 普通网络/流量恢复作为外网出口；带 VPN 的 WiFi 保持切断（走网关）。
  if [ -f "$VPN_CUT_FLAG" ] && \
     [ "${GW_MAP_ACTIVE:-0}" != 1 ] && \
     { [ "$IS_HOME_WIFI" != 1 ] || [ "${HOME_WIFI_VPN:-0}" != 1 ]; } && \
     [ "$UPLINK_TYPE" != "none" ]; then
    vpn_restore
  fi

  case "$CUR_STATE" in
    P1)
# 先切 VPN 再拆分流：避免"分流已拆、隧道还在"的全机黑洞窗口
vpn_cut
smart_clear
VPN_DEV=tailscale0
if [ "$CUR_IPV6_MODE" = system ]; then fw_ipv6_block_off; else fw_ipv6_block_on "$VPN_DEV" || return 1; fi
dns_stop_chinadns
fw_direct_apps_clear
direct_clear_owned
fw_remove_old_ip_split
dns_failopen_off
;;
    P2)
# 带 VPN 的网关 WiFi（gw-map 匹配）：切断手机内核隧道，名单应用改走
# 网关1617，避免双隧道并存互相拖累（与 P1 的 WiFi VPN 标记同语义，
# 区别是 P2 保留 PDM 分流：国内直连、DNS 仍由本模块接管）。
[ "${GW_MAP_ACTIVE:-0}" = 1 ] && vpn_cut
# 真实网络切换（uplink 指纹与已应用值不同）：踢 tailscale 快速重建
# 隧道，把 VPN 可用时间从 20-30s 缩到约 1s。回摆/配置变更不触发。
_kick_dev=$(cat "$RUN_DIR/last.kick.dev" 2>/dev/null)
if [ "${GW_MAP_ACTIVE:-0}" != 1 ] && [ -n "$UPLINK_DEV" ] && [ "$UPLINK_DEV" != "$_kick_dev" ]; then
  kernel_vpn_reconnect
  printf "%s" "$UPLINK_DEV" > "$RUN_DIR/last.kick.dev" 2>/dev/null
fi
if [ "$CUR_IPV6_MODE" = system ]; then
  fw_ipv6_block_off
elif [ "$CUR_IPV6_MODE" = "reject_wan" ]; then
  fw_ipv6_block_on || return 1
else
  fw_ipv6_block_on "$VPN_DEV" || return 1
  CUR_IPV6_MODE="vpn_only"
fi
if [ "$_lockdown" != 0 ] && [ "$_lockdown" != null ]; then
  smart_clear
  fw_direct_apps_clear
else
  if smart_apply; then
    if [ "$CUR_DNS_MODE" = chinadns ]; then
      smart_dns_apply || pdm_log "国内 DNS 路由未完整应用"
    else
      smart_dns_clear
    fi
  else
    pdm_log "自动分流未启用，请检查路由表、网段文件与设备支持"
  fi
  fresh || { rm -f "$FP_FILE"; return 75; }
  fw_vpn_table_update
  # 国外应用自动识别较重（pm list 扫描），只在配置变更/开机 apply 时执行，
  # 普通网络事件不跑，保证走动切换流畅；新装应用可用 vpn-apps-auto 手动触发。
  if [ "${_force:-0}" = 1 ]; then vpn_apps_auto; fi
  fw_direct_apps_apply || pdm_log "应用直连规则未能完整应用"
fi
if [ "$CUR_DNS_MODE" = "chinadns" ]; then
  # Keep the current listener and NAT in place across uplink changes.
  # 复用判定只探测国内路：trusted(DoT) 走隧道，隧道抖动时会误判解析器
  # 故障而重启——重启修不好隧道，反而每次制造约20秒全机DNS空窗
  # （审核实测：force 事件后 baidu 全部超时都落在这个窗口）。
  # 国内路失败才说明 chinadns 真的坏了，才走重建。
  _reuse=0
  # 不看 _force：force 只代表"上下文变了需重算"，DNS 是否重启只应由
  # dns.rev（DNS 配置指纹）决定。原实现 force 一律重启，导致每次改
  # vpn-app 等无关配置都制造 6~20 秒全机 DNS 空窗（审核实测 baidu
  # 超时全部落在该窗口，域名 /32 路由也因窗口内查询失败而丢失）。
  if [ "$(cat "$RUN_DIR/dns.rev" 2>/dev/null)" = "$_dns_revision" ] &&
     dns_is_running && { dns_probe domestic 4 || dns_probe domestic 4; }; then
    if dns_nat_is_first || dns_install_nat_rules; then
      _reuse=1
    else
      pdm_log "DNS: NAT 规则重装失败，改为重建解析器"
    fi
  fi
  if [ "$_reuse" = 1 ]; then
    CUR_DNS_MODE=$(dns_engine)
    pdm_log "DNS: 国内路查询通过，复用现有解析器"
  else
    dns_stop_chinadns
    CUR_DNS_MODE=checking
    write_status
    if dns_start_chinadns; then
      CUR_DNS_MODE=$(dns_engine)
      printf '%s\n' "$_dns_revision" > "$RUN_DIR/dns.rev"
    else
      CUR_DNS_MODE="system_failopen"
      dns_failopen_off
    fi
  fi
else
  dns_stop_chinadns
  dns_failopen_off
  fw_remove_old_ip_split
fi
# 域名解析必须放在 DNS 就绪之后：force 重建若赶上解析器重启窗口，
# 查询全部失败会导致域名 /32 路由丢失（审核实测）。
vpn_domains_apply "${_force:-0}"
;;
    P3)
dns_stop_chinadns
fw_teardown_all "$CUR_IPV6_MODE"
dns_failopen_off
;;
  esac

  fresh || { rm -f "$FP_FILE"; return 75; }
  case "$CUR_DNS_MODE" in
    chinadns) ACTIVE_DNS="$TRUST_DNS" ;;
    doh)
if [ -n "$HOME_DNS_ROUTER" ]; then ACTIVE_DNS="udp://$HOME_DNS_ROUTER#15353"
else ACTIVE_DNS=https://1.1.1.1/dns-query; fi ;;
  esac
  fw_remove_boot_chain
  if [ "${VPN_LINK_FAILED:-0}" = 1 ]; then
    # VPN 切断/恢复失败：不固化指纹（FP/applied.uplink 已在失败处置空），
    # 下次事件指纹必不匹配 → 强制重建重试，避免 early return 永久跳过。
    rm -f "$FP_FILE" "$RUN_DIR/applied.uplink"
  else
    printf '%s\n' "$_new_fp" > "$FP_FILE" 2>/dev/null
    # 同步写入上行链路最小指纹，供 reconcile 做"波动回摆"检测
    uplink_fp > "$RUN_DIR/applied.uplink" 2>/dev/null
  fi
  write_status
  release_lock "$APPLY_LOCK"
  return 0
}
