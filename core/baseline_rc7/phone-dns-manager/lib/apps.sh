#!/system/bin/sh
# package, CIDR, requested path. A narrower prefix always wins.
validate_rules() {
  awk '
    NF==0 {next}
    NF!=3 || length($1)>200 || $1!~/^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$/ || $3!~/^(direct|vpn)$/ || ++count>96 {exit 1}
    {
      n=split($2,c,"/"); if(n==1)c[2]=32
      if(n>2 || c[2]!~/^([1-9]|[12][0-9]|3[0-2])$/ || split(c[1],ip,".")!=4) exit 1
      x=0
      for(i=1;i<=4;i++){if(ip[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || ip[i]>255)exit 1; x=x*256+ip[i]}
      if((ip[1]==100 && c[2]<10) || (ip[1]==192 && c[2]<16) || (ip[1]==169 && c[2]<16) || (ip[1]==172 && c[2]<12) || c[2]<8 || x%(2^(32-c[2]))!=0 || ip[1]==0 || ip[1]==10 || ip[1]==127 || ip[1]>=224 ||
         (ip[1]==100 && ip[2]>=64 && ip[2]<=127) || (ip[1]==192 && ip[2]==168) ||
         (ip[1]==169 && ip[2]==254) || (ip[1]==172 && ip[2]>=16 && ip[2]<=31))exit 1
      key=$1 " " c[1] "/" c[2]
      if(seen[key]++)exit 1
      print key, $3
    }'
}
app_rules_clear() {
  local pref uid dst path
  [ -f "$RUN_DIR/routes.owned" ] || return 0
  while read -r pref uid dst path; do
    if [ "$pref" = 9480 ]; then
      case "$path" in
        system) ip -4 rule del pref 9480 uidrange "$uid-$uid" goto 9591 2>/dev/null ;;
        52|1617) ip -4 rule del pref 9480 fwmark 0/0x10000 uidrange "$uid-$uid" lookup "$path" 2>/dev/null ;;
      esac
      continue
    fi
    case "$path" in
      52|1615) ip -4 rule del pref "$pref" uidrange "$uid-$uid" to "$dst" lookup "$path" 2>/dev/null ;;
      prohibit) ip -4 rule del pref "$pref" uidrange "$uid-$uid" to "$dst" prohibit 2>/dev/null ;;
    esac
  done < "$RUN_DIR/routes.owned"
  rm -f "$RUN_DIR/routes.owned"
}
app_rules_apply() {
  local pkg dst path pref uid table
  app_rules_clear
  app_default_apply || return 1
  [ -s "$APP_RULES" ] && [ -s "$DIRECT_APPS_FILE" ] || return 0
  validate_rules < "$APP_RULES" > "$RUN_DIR/routes.valid" || return 1
  if ip -4 rule show | grep -qE '^94[0-6][0-9]:'; then pdm_log "专属规则优先级被占用"; return 1; fi
  while read -r pkg dst path; do
    grep -Fxq "$pkg" "$DIRECT_APPS_FILE" || continue
    pref=$((9400 + (32 - ${dst##*/}) * 2))
    table=1615
    if [ "$path" = vpn ]; then
      if [ "$VPN_CORE" != shellscaled ] || ! iprt -4 route show table 52 default | grep -q '^default dev tailscale0'; then
        pdm_log "无法确认 VPN 出口，未应用 $pkg $dst"; continue
      fi
      table=52
    fi
    for uid in $(resolve_pkg_uids "$pkg"); do
      fresh || return 1
      if [ "$pkg" = com.netease.uuremote ] && [ "$path" = direct ]; then
        ip -4 rule add pref "$((pref+1))" uidrange "$uid-$uid" to "$dst" prohibit || return 1
        echo "$((pref+1)) $uid $dst prohibit" >> "$RUN_DIR/routes.owned"
      fi
      ip -4 rule add pref "$pref" uidrange "$uid-$uid" to "$dst" lookup "$table" || return 1
      echo "$pref $uid $dst $table" >> "$RUN_DIR/routes.owned"
    done
  done < "$RUN_DIR/routes.valid"
}
app_mode() {
  local mode
  mode=$(awk -v p="$1" '$1==p{print $2;exit}' "$APP_MODES" 2>/dev/null)
  case "$mode" in auto|direct|system|vpn) echo "$mode"; return ;; esac
  case "$1" in
    com.tencent.mm|com.tencent.mobileqq|com.netease.uuremote) echo auto ;;
    *) echo direct ;;
  esac
}
# vpn-domains.txt（国外域名白名单）：把这些域名解析出的 IP 以 /32 加进
# table1616（所有应用的分流表），next-hop 用旁路由 VPN 网关。
# 放1616而非1617：普通应用流量只查1616（rule9590），1617 仅供 vpn 应用
# 的 rule9480 引用——放1617 普通应用永远匹配不到（审核发现的语义 bug）。
# 解析结果缓存在 vpn-domains.resolved：路由仍在则跳过查询，避免每次网络
# 事件都对每个域名做 DNS（切换卡顿源之一）；force（配置变更）时全量重解析。
vpn_domains_apply() {
  [ -s "$VPN_DOMAINS_FILE" ] || return 0
  [ "${GW_MAP_ACTIVE:-0}" = 1 ] && [ -n "$VPN_GW" ] && [ -n "$UPLINK_DEV" ] || return 0
  local domain ip oldip map="$RUN_DIR/vpn-domains.resolved"
  if [ "${1:-0}" = 1 ] && [ -f "$map" ]; then
    while read -r oldip _dom; do
      [ -n "$oldip" ] && iprt -4 route del "$oldip/32" dev "$UPLINK_DEV" table 1616 2>/dev/null
    done < "$map"
    rm -f "$map"
  fi
  touch "$map" 2>/dev/null
  while IFS= read -r domain || [ -n "$domain" ]; do
    domain=$(printf '%s' "$domain" | tr -d '\r\n ' | tr 'A-Z' 'a-z')
    [ -n "$domain" ] || continue
    case "$domain" in \#*) continue ;; esac
    ip=$(awk -v d="$domain" '$2==d{print $1; exit}' "$map" 2>/dev/null)
    # 已解析且当前网关下路由仍在 → 跳过查询
    if [ -n "$ip" ] && iprt -4 route show table 1616 2>/dev/null | grep -q "^$ip/32 via $VPN_GW "; then
      continue
    fi
    ip=$(query_dns "$domain")
    [ -n "$ip" ] || continue
    iprt -4 route replace "$ip/32" via "$VPN_GW" dev "$UPLINK_DEV" table 1616 proto 242 2>/dev/null || continue
    grep -v " $domain\$" "$map" > "$map.tmp" 2>/dev/null || :
    printf '%s %s\n' "$ip" "$domain" >> "$map.tmp"
    mv -f "$map.tmp" "$map"
  done < "$VPN_DOMAINS_FILE"
}

# 自动识别已安装的国外应用，加入 VPN 白名单（mode=vpn）。
# 按包名前缀匹配常见国外服务，跳过已在列表中的。
# engine 启动时调用一次，新装国外 APP 自动纳入。
FOREIGN_PKG_PATTERNS='^com\.google\.|^com\.youtube\.|^com\.facebook\.|^com\.instagram\.|^com\.whatsapp\.|^com\.threads\.|^com\.twitter\.|^com\.x\.|^org\.telegram\.|^com\.telegram\.|^com\.snapchat\.|^com\.netflix\.|^com\.spotify\.|^com\.reddit\.|^com\.discord\.|^org\.thoughtcrime\.|^com\.github\.|^com\.dropbox\.|^com\.slack\.|^com\.zoom\.|^com\.linkedin\.|^com\.pinterest\.|^com\.tiktok\.|^com\.zhiliaoapp\.|^jp\.naver\.line\.|^com\.kakao\.|^com\.viber\.|^com\.amazon\.|^com\.ebay\.|^com\.paypal\.|^com\.coinbase\.|^org\.videolan\.|^com\.adobe\.|^com\.nvidia\.|^com\.valvesoftware\.|^com\.epicgames\.|^com\.ubisoft\.|^com\.activision\.|^com\.ea\.|^com\.riotgames\.|^com\.duckduckgo\.|^org\.mozilla\.|^com\.brave\.|^com\.opera\.|^com\.microsoft\.|^com\.signal\.|^com\.openai\.|^org\.signal\.'

vpn_apps_auto() {
  local pkg added=0
  [ -f "$DIRECT_APPS_FILE" ] || touch "$DIRECT_APPS_FILE"
  touch "$APP_MODES" 2>/dev/null
  for pkg in $(timeout 10 pm list packages -3 2>/dev/null | awk -F: '{print $2}'); do
    package_name "$pkg" || continue
    grep -Fxq "$pkg" "$DIRECT_APPS_FILE" 2>/dev/null && continue
    if printf '%s' "$pkg" | grep -qE "$FOREIGN_PKG_PATTERNS"; then
      printf '%s\n' "$pkg" >> "$DIRECT_APPS_FILE"
      awk -v p="$pkg" '$1!=p' "$APP_MODES" > "$APP_MODES.tmp.$$" 2>/dev/null
      printf '%s vpn\n' "$pkg" >> "$APP_MODES.tmp.$$"
      mv "$APP_MODES.tmp.$$" "$APP_MODES" 2>/dev/null
      added=$((added + 1))
    fi
  done
  [ "$added" -gt 0 ] && pdm_log "自动识别 $added 个国外应用加入 VPN 白名单"
  return 0
}

app_default_apply() {
  local pkg uid mode target _def_gw has_vpn=0 _guard=0
  [ -s "$DIRECT_APPS_FILE" ] || return 0
  # pref 9480 为本模块专属段：先整体清空（含未记录到 routes.owned 的残留、
  # 上次模式切换遗留的1617/goto规则），再按当前配置重建。
  # 依赖 routes.owned 的清理是死代码——app_rules_clear 已先删该文件。
  while ip -4 rule show pref 9480 2>/dev/null | grep -q '^9480:'; do
    ip -4 rule del pref 9480 2>/dev/null || break
    _guard=$((_guard + 1))
    [ "$_guard" -gt 64 ] && break
  done
  rm -f "$RUN_DIR/routes.owned"
  while read -r pkg; do
    mode=$(app_mode "$pkg")
    case "$mode" in
      vpn)
        has_vpn=1
        # VPN 出口优先级：内核隧道 > 旁路由网关(5.2) > 跳过
        if [ "$VPN_CORE" = shellscaled ] && iprt -4 route show table 52 default 2>/dev/null | grep -q '^default dev tailscale0'; then
          target=52
        elif [ "${GW_MAP_ACTIVE:-0}" = 1 ] && [ -n "$VPN_GW" ] && iprt -4 route show table 1617 default 2>/dev/null | grep -q '^default'; then
          target=1617
        else
          pdm_log "VPN 出口不可确认，跳过 $pkg"
          continue
        fi ;;
      system)
        # Bypass only PDM's public rule. A goto must resolve to an existing rule.
        ip -4 rule show pref 9591 | grep -q 'lookup 1616' || { pdm_log "无法安全跳过公共分流，跳过 $pkg"; continue; }
        ip -4 rule show | awk -F: '$1>9480 && $1<9591 && $0!~/lookup 161[56] / {bad=1} END{exit bad}' ||
          { pdm_log "优先级间有外部规则，跳过 $pkg"; continue; }
        target=system ;;
      *) continue ;;
    esac
    for uid in $(resolve_pkg_uids "$pkg"); do
      if [ "$target" = system ]; then
        ip -4 rule add pref 9480 uidrange "$uid-$uid" goto 9591 || return 1
      else
        ip -4 rule add pref 9480 fwmark 0/0x10000 uidrange "$uid-$uid" lookup "$target" || return 1
      fi
      echo "9480 $uid default $target" >> "$RUN_DIR/routes.owned"
    done
  done < "$DIRECT_APPS_FILE"
  # 存在 vpn 模式 APP 时，table1616 加 default：让默认 APP 的国外流量
  # 落在国内直连出口上，而不是 fall through 到内核隧道（白名单 VPN 语义）。
  if [ "$has_vpn" = 1 ] && [ -n "$UPLINK_DEV" ]; then
    _def_gw="$UPLINK_GW"
    [ -n "$CN_GW" ] && _def_gw="$CN_GW"
    if [ -n "$_def_gw" ]; then iprt -4 route replace default via "$_def_gw" dev "$UPLINK_DEV" table 1616 proto 242 2>/dev/null; else iprt -4 route replace default dev "$UPLINK_DEV" table 1616 proto 242 2>/dev/null; fi
  fi
  return 0
}
