#!/system/bin/sh
# lib/probe.sh -- 现场网络、SIM、Wi-Fi、VPN、IPv6 隧道真实路由与私人 DNS 探测（只读）

probe_uplink() {
  UPLINK_ADDRS=
  ACTIVE_INFO=
  UPLINK_DEV=""
  UPLINK_GW=""
  UPLINK_TYPE="none"

  local active dev
  active=$(dumpsys connectivity 2>/dev/null | awk '/Active default network:/{n=$NF}
    n!="" && index($0,"NetworkAgentInfo{network{" n "}") {print;exit}')
  dev=$(printf '%s\n' "$active" | awk '{for(i=1;i<NF;i++)if($i~/InterfaceName:$/){print $(i+1);exit}}')
  case "$dev" in wlan*|rmnet*|ccmni*|wwan*|seth_lte*) ;; *) return 0 ;; esac
  case "$dev" in *[!a-zA-Z0-9_.-]*) return 0 ;; esac
  _line=$(iprt -4 route show table "$dev" default 2>/dev/null | grep '^default ' | head -1)
  UPLINK_ADDRS=
  ACTIVE_INFO=$active
  UPLINK_ADDRS=$(ip -o addr show dev "$dev" scope global | awk '{print $4}' | cksum)
  if [ -n "$_line" ]; then
    UPLINK_DEV=$(printf '%s\n' "$_line" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
    UPLINK_GW=$(printf '%s\n' "$_line" | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
    case "$UPLINK_DEV" in
      wlan*) UPLINK_TYPE="wifi" ;;
      rmnet*|ccmni*|wwan*|seth_lte*)
        UPLINK_TYPE="cell"
        # Some modems report their own /32 as the gateway. Android accepts
        # this in its native table, but rejects it with "onlink".
        if ip -o -4 addr show dev "$UPLINK_DEV" | awk -v gw="$UPLINK_GW" '$4==gw"/32"{found=1} END{exit !found}'; then
          UPLINK_GW=""
        fi
        ;;
      *) UPLINK_TYPE="other" ;;
    esac
  fi
}

probe_wifi_ssid() {
  local wifi
  WIFI_SSID=""
  WIFI_BSSID=""
  [ "$UPLINK_TYPE" = wifi ] || return 0
  wifi=$(timeout 3 cmd wifi status 2>/dev/null)
  WIFI_SSID=$(printf '%s\n' "$wifi" | sed -n 's/.*SSID: "\(.*\)", BSSID: .*/\1/p' | head -n 1)
  WIFI_SSID=$(sanitize_line "$WIFI_SSID")
  WIFI_BSSID=$(printf '%s\n' "$wifi" | sed -n 's/.*BSSID: \([0-9A-Fa-f:]*\),.*/\1/p' | head -n 1 | tr 'A-F' 'a-f')
  case "$WIFI_BSSID" in 00:00:00:00:00:00|02:00:00:00:00:00) WIFI_BSSID="" ;; esac
  printf '%s\n' "$WIFI_BSSID" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' || WIFI_BSSID=""
}

probe_home_wifi() {
  local ssid bssid v6 stamp wvpn
  IS_HOME_WIFI=0; HOME_V6=unknown; AMBIGUOUS=0; HOME_WIFI_VPN=0
  [ -n "$WIFI_SSID" ] && [ -f "$HOME_WIFI_FILE" ] || return 0
  while IFS='|' read -r ssid bssid v6 stamp wvpn; do
    [ "$ssid" = "$WIFI_SSID" ] || continue
    if [ -n "$WIFI_BSSID" ] && [ "$bssid" = "$WIFI_BSSID" ]; then
      IS_HOME_WIFI=1; AMBIGUOUS=0
      case "$v6" in yes|no) HOME_V6=$v6 ;; esac
      # 第5字段：该 WiFi 的软路由是否自带 VPN（1=有,其余/缺失=无）
      case "$wvpn" in 1) HOME_WIFI_VPN=1 ;; *) HOME_WIFI_VPN=0 ;; esac
      break
    fi
    AMBIGUOUS=1
  done < "$HOME_WIFI_FILE"
}
probe_captive_portal() {
  IS_CAPTIVE=0
  case "$ACTIVE_INFO" in *CAPTIVE_PORTAL*) IS_CAPTIVE=1 ;; esac
}
probe_default_sim() {
  local slot ops field
  SIM_MCCMNC=; SIM_REGION=unknown; ROAMING=unknown; SIM_SLOT=unknown
  SUB_ID=$(settings get global multi_sim_data_call 2>/dev/null)
  case "$SUB_ID" in ''|*[!0-9]*) SUB_ID=unknown; return 0 ;; esac
  slot=$(dumpsys isub 2>/dev/null | awk -v id="$SUB_ID" '
    /SubscriptionInfoInternal:/ && index($0," id=" id " ") {
      for(i=1;i<=NF;i++)if($i~/^simSlotIndex=[0-9]+$/){split($i,a,"=");print a[2];exit}
    }')
  case "$slot" in 0|1|2|3) field=$((slot+1)); SIM_SLOT=$field ;; *) return 0 ;; esac
  SIM_MCCMNC=$(getprop gsm.sim.operator.numeric | awk -F, -v n="$field" '{print $n}')
  ROAMING=$(getprop gsm.operator.isroaming | awk -F, -v n="$field" '{print $n}')
  case "$ROAMING" in true|false) ;; *) ROAMING=unknown ;; esac
  printf '%s\n' "$SIM_MCCMNC" | grep -Eq '^[0-9]{5,6}$' || { SIM_MCCMNC=; return 0; }
  case "$SIM_MCCMNC" in 460*) SIM_REGION=cn ;; *) SIM_REGION=foreign ;; esac
}

probe_vpn() {
  VPN_ACTIVE="0"
  VPN_CORE="none"
  VPN_DEV=""
  VPN_IPV6_READY="0"
  TS_ACTIVE="0"
  SHELLSCALED_DNS_CHAIN="0"

  # 1. Shellscaled (tailscale0)：同时检查默认路由或 Tailscale table 52 出口规则
  if ip link show tailscale0 >/dev/null 2>&1; then
    _ts_up=$(ip -o -4 addr show dev tailscale0 2>/dev/null | grep -c 'inet ')
    if [ "${_ts_up:-0}" -gt 0 ]; then
      TS_ACTIVE="1"
      if iprt -4 route show table all 2>/dev/null | grep -qE '^default .*dev tailscale0' || \
         iprt -4 route show table 52 2>/dev/null | grep -q '^default '; then
        VPN_ACTIVE="1"
        VPN_CORE="shellscaled"
        VPN_DEV="tailscale0"
      fi
    fi
  fi

  # 2. Magic V2Ray (xraytun0 或 XRAY 规则链 + xray 进程)
  if [ "$VPN_ACTIVE" != "1" ]; then
    if ip link show xraytun0 >/dev/null 2>&1 && ip -o -4 addr show dev xraytun0 2>/dev/null | grep -q 'inet '; then
      VPN_ACTIVE="1"
      VPN_CORE="magic_v2ray"
      VPN_DEV="xraytun0"
    elif pidof xray >/dev/null 2>&1 && iptables -w 1 -t mangle -S 2>/dev/null | grep -qi 'XRAY'; then
      VPN_ACTIVE="1"
      VPN_CORE="magic_v2ray"
      VPN_DEV="xray_tproxy"
    fi
  fi

  # 实测当前活跃 VPN 是否真的具备 IPv6 默认路由与公网 IPv6 地址（不盲信用户开关）
  if [ "$VPN_ACTIVE" = "1" ] && [ -n "$VPN_DEV" ] && [ "$VPN_DEV" != "xray_tproxy" ]; then
    if ip -6 route get 2606:4700:4700::1111 uid 10000 2>/dev/null |
       awk -v dev="$VPN_DEV" '{for(i=1;i<NF;i++) if($i=="dev" && $(i+1)==dev) found=1} END{exit !found}' &&
       ip -o -6 addr show dev "$VPN_DEV" scope global 2>/dev/null | grep -q 'inet6 '; then
      VPN_IPV6_READY="1"
    fi
  fi

  if iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -q 'shellscaled_dns'; then
    SHELLSCALED_DNS_CHAIN="1"
  fi
}

probe_private_dns() {
  PRIVATE_DNS_MODE=$(settings get global private_dns_mode 2>/dev/null)
  PRIVATE_DNS_SPEC=$(settings get global private_dns_specifier 2>/dev/null)
  [ "$PRIVATE_DNS_MODE" = "null" ] && PRIVATE_DNS_MODE="off"
  [ "$PRIVATE_DNS_SPEC" = "null" ] && PRIVATE_DNS_SPEC=""
}

# 双网关探测与故障转移判定（基于真实事实，事件驱动单次探测，非循环）：
# gw-map.txt 格式 ssid|bssid|cn_gw|vpn_gw（bssid 为 - 表示任意接入点）。
# cn_gw = 国内直连网关；vpn_gw = 旁路由 VPN 出口。
# 判定：国内 next-hop 优先 cn_gw（直连快），不可达则切 vpn_gw；
# 两个都不通 = 链路瞬断（走动），保持上次选择不切换。
# 国外表流量：vpn_gw 可达且未开手机隧道时，table1616 加 default via vpn_gw。
gw_alive() {
  [ -n "$1" ] || return 1
  ping -c1 -W1 "$1" >/dev/null 2>&1 && return 0
  sleep 0.3
  ping -c1 -W1 "$1" >/dev/null 2>&1
}

probe_gw_map() {
  GW_MAP_ACTIVE=0; CN_GW=""; VPN_GW=""; ACTIVE_GW=""; GW_DEFAULT=0
  [ -n "$WIFI_SSID" ] && [ -f "$GW_MAP_FILE" ] || return 0
  local ssid bssid cn_gw vpn_gw _last_gw
  while IFS='|' read -r ssid bssid cn_gw vpn_gw; do
    [ "$ssid" = "$WIFI_SSID" ] || continue
    [ -z "$bssid" ] || [ "$bssid" = "-" ] || [ "$bssid" = "$WIFI_BSSID" ] || continue
    GW_MAP_ACTIVE=1; CN_GW="$cn_gw"; VPN_GW="$vpn_gw"
    break
  done < "$GW_MAP_FILE"
  [ "$GW_MAP_ACTIVE" = 1 ] || return 0
  # 同一 reconcile 进程内健康探测只做一次：回摆检测与正式重算各调用一次
  # probe_all，重复 ping 会在网关不可达时让每次事件多等最多约9秒。
  if [ "${GW_HEALTH_PROBED:-0}" != 1 ]; then
    GW_CN_OK=0; GW_VPN_OK=0
    gw_alive "$CN_GW" && GW_CN_OK=1
    gw_alive "$VPN_GW" && GW_VPN_OK=1
    GW_HEALTH_PROBED=1
  fi
  _last_gw=$(cat "$RUN_DIR/active.gw" 2>/dev/null)
  if [ "$GW_CN_OK" = 1 ]; then
    ACTIVE_GW="$CN_GW"
  elif [ "$GW_VPN_OK" = 1 ]; then
    ACTIVE_GW="$VPN_GW"
  else
    # 两个网关都不通：可能是链路瞬断（走动），保持上次选择，避免误切换
    ACTIVE_GW="${_last_gw:-$CN_GW}"
  fi
  # 国外表 default：vpn_gw 可达即启用（不看隧道状态——带 VPN 的网关 WiFi
  # 会先切断内核隧道，1617 需在同一次 reconcile 内就绪供名单应用使用）
  if [ "$GW_VPN_OK" = 1 ]; then
    GW_DEFAULT=1
  fi
  if [ "$ACTIVE_GW" != "$_last_gw" ] && [ -n "$_last_gw" ]; then
    pdm_log "网关故障转移: $_last_gw -> $ACTIVE_GW (cn=$CN_GW vpn=$VPN_GW)"
  fi
  printf '%s' "$ACTIVE_GW" > "$RUN_DIR/active.gw"
}

probe_all() {
  probe_uplink
  probe_wifi_ssid
  probe_home_wifi
  probe_captive_portal
  probe_default_sim
  probe_vpn
  probe_private_dns
  probe_gw_map
}
