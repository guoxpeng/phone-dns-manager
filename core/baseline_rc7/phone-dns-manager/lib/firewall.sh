#!/system/bin/sh
. "$MODDIR/lib/play.sh"
. "$MODDIR/lib/apps.sh"
. "$MODDIR/lib/home.sh"
# 独立防火墙链与应用 UID 路由

_clean_ipt_chain() {
  _bin="$1"; _tbl="$2"; _chain="$3"
  _i=0
  while [ "$_i" -lt 6 ] && "$_bin" -w 2 -t "$_tbl" -D OUTPUT -j "$_chain" 2>/dev/null; do _i=$((_i + 1)); done
  "$_bin" -w 2 -t "$_tbl" -F "$_chain" 2>/dev/null
  "$_bin" -w 2 -t "$_tbl" -X "$_chain" 2>/dev/null
}

# 动态挑选未被占用的 ip rule 优先级（避免与系统或其他 VPN 冲突）
_pick_free_pref() {
  _start="$1"
  _p="$_start"
  _max=$((_start + 40))
  _rules=$(ip -4 rule show 2>/dev/null)
  while [ "$_p" -le "$_max" ]; do
    if ! printf '%s\n' "$_rules" | grep -q "^${_p}:"; then
      echo "$_p"
      return 0
    fi
    _p=$((_p + 1))
  done
  return 1
}

fw_remove_boot_chain() {
  _clean_ipt_chain iptables nat PDM_BOOT
}

# 1. 公网 IPv6 防泄漏（REJECT 秒回落 IPv4，放行局域网与 tailscale0）
fw_ipv6_block_on() {
  local dev="$1"
  case "$dev" in *[!a-zA-Z0-9_.-]*) return 1 ;; esac
  # ip6tables-restore commits the chain and hook together without clearing other chains.
  {
    echo '*filter'
    echo ':PDM_V6_BLOCK - [0:0]'
    echo '-F PDM_V6_BLOCK'
    echo '-A PDM_V6_BLOCK -o lo -j RETURN'
    [ -z "$dev" ] || echo "-A PDM_V6_BLOCK -o $dev -j RETURN"
    for net in ::1/128 fe80::/10 fc00::/7 ff00::/8; do echo "-A PDM_V6_BLOCK -d $net -j RETURN"; done
    for type in 1 2 3 4 133 134 135 136; do echo "-A PDM_V6_BLOCK -p ipv6-icmp --icmpv6-type $type -j RETURN"; done
    echo '-A PDM_V6_BLOCK -p udp --dport 546:547 -j RETURN'
    echo '-A PDM_V6_BLOCK -j REJECT'
    ip6tables -w 2 -t filter -C OUTPUT -j PDM_V6_BLOCK 2>/dev/null || echo '-I OUTPUT 1 -j PDM_V6_BLOCK'
    echo COMMIT
  } | timeout 5 ip6tables-restore -w 2 --noflush || { pdm_log "IPv6 规则提交失败，保留原链"; return 1; }
}

fw_ipv6_block_off() {
  _clean_ipt_chain ip6tables filter PDM_V6_BLOCK
}

fw_ipv6_dns_block_off() {
  _clean_ipt_chain ip6tables filter PDM_V6_DNS
}

fw_dot_guard_off() {
  _clean_ipt_chain iptables filter PDM_DOT_BLOCK
}


fw_doh_guard_off() {
  _clean_ipt_chain iptables filter PDM_DOH_BLOCK
}

# 3. 准备国内直连路由表 1615
direct_clear_owned() {
  local record="$RUN_DIR/direct.owned" dest dev gw
  [ -s "$record" ] || return 0
  while read -r dest dev gw; do
    case "$dest" in
      default)
        if [ -n "$gw" ]; then
          iprt -4 route del default via "$gw" dev "$dev" table "$PDM_DIRECT_TABLE" proto 242 2>/dev/null
        else
          iprt -4 route del default dev "$dev" table "$PDM_DIRECT_TABLE" proto 242 2>/dev/null
        fi ;;
      127.0.0.0/8|100.64.0.0/10|10.0.0.0/8|172.16.0.0/12|192.168.0.0/16|169.254.0.0/16)
        iprt -4 route del throw "$dest" table "$PDM_DIRECT_TABLE" proto 242 2>/dev/null ;;
    esac
  done < "$record"
  rm -f "$record"
}

fw_setup_direct_table() {
  local dev="$1" gw="$2" cidr record="$RUN_DIR/direct.owned"
  [ -n "$dev" ] || return 1
  direct_clear_owned || return 1
  # 网络切换后 owned 记录可能过期（旧网关删不掉新路由），残留会让下面的
  # 检查误判为非本模块路由而中断。1615 是本模块专属表，flush 掉残留重建。
  iprt -4 route flush table 1615 2>/dev/null
  if [ -n "$(iprt -4 route show table "$PDM_DIRECT_TABLE" 2>/dev/null)" ]; then
    pdm_log "直连表存在非本模块路由，保留原表并跳过应用直连"
    return 1
  fi
  : > "$record" || return 1
  for cidr in 127.0.0.0/8 100.64.0.0/10 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16; do
    iprt -4 route add throw "$cidr" table "$PDM_DIRECT_TABLE" proto 242 || { direct_clear_owned; return 1; }
    echo "$cidr" >> "$record"
  done
  if [ -n "$gw" ]; then
    iprt -4 route add default via "$gw" dev "$dev" onlink table "$PDM_DIRECT_TABLE" proto 242 || { direct_clear_owned; return 1; }
  else
    iprt -4 route add default dev "$dev" table "$PDM_DIRECT_TABLE" proto 242 || { direct_clear_owned; return 1; }
  fi
  echo "default $dev $gw" >> "$record"
}

fw_delete_uid_rules() {
  local pref="$1" range
  [ -n "$pref" ] || return 0
  ip -4 rule show pref "$pref" lookup "$PDM_DIRECT_TABLE" |
    awk '{for(i=1;i<NF;i++) if($i=="uidrange") print $(i+1)}' |
    while IFS= read -r range; do
      ip -4 rule del pref "$pref" uidrange "$range" lookup "$PDM_DIRECT_TABLE" 2>/dev/null
    done
}

# 全用户空间包名 -> UID 实时解析（兼容主用户、双开/分身与工作资料）
resolve_pkg_uids() {
  _pkg="$1"
  [ -n "$_pkg" ] || return 0
  _app_id=$(awk -v p="$_pkg" '$1==p {id=$2} {used[$2]++} END{if(id>=10000 && used[id]==1) print id}' /data/system/packages.list 2>/dev/null)
  [ -n "$_app_id" ] || { pdm_log "应用缺失或共享 UID，跳过 $_pkg"; return 1; }

  _found=0
  for _udir in /data/user/*; do
    _u="${_udir##*/}"
    case "$_u" in ''|*[!0-9]*) continue ;; esac
    if [ -d "$_udir/$_pkg" ]; then
      echo $(( _u * 100000 + _app_id ))
      _found=1
    fi
  done
  [ "$_found" = 1 ] && return 0
  # 应用已安装但数据目录尚未创建（未首次运行/被清理）：
  # packages.list 已给出 app_id，按默认用户(user0)直接输出 uid，避免漏配规则。
  if [ -d /data/user/0 ]; then
    echo "$_app_id"
    return 0
  fi
  return 1
}

# 4. 手动勾选 App UID 国内直连（先建新规则，再删旧规则，零空窗切换）
fw_direct_apps_apply() {
  local _pkg _uid _old_pref _new_pref _uu_uids _added _oip _i
  [ -n "$UPLINK_DEV" ] && [ -s "$DIRECT_APPS_FILE" ] || {
    fw_direct_apps_clear
    direct_clear_owned
    return 0
  }

  fw_setup_direct_table "$UPLINK_DEV" "$UPLINK_GW" || { fw_direct_apps_clear; return 1; }

  _old_pref=$(cat "$PREF_UID_FILE" 2>/dev/null)
  _new_pref=$(_pick_free_pref 9500) || return 1
  _uu_uids=""
  _added=0
  local failed=0

  while IFS= read -r _pkg || [ -n "$_pkg" ]; do
    case "$_pkg" in ""|\#*) continue ;; esac
    _pkg=$(printf '%s' "$_pkg" | tr -d '\r ')
    [ "$(app_mode "$_pkg")" = direct ] || continue
    for _uid in $(resolve_pkg_uids "$_pkg"); do
      if ip -4 rule add pref "$_new_pref" uidrange "${_uid}-${_uid}" lookup "$PDM_DIRECT_TABLE" 2>/dev/null; then
        _added=$((_added + 1))
      else
        failed=1
      fi
    done
  done < "$DIRECT_APPS_FILE"

  # 新规则到位后再删旧优先级规则，避免切换空窗
  if [ -n "$_old_pref" ] && [ "$_old_pref" != "$_new_pref" ]; then
    fw_delete_uid_rules "$_old_pref"
  fi
  printf '%s\n' "$_new_pref" > "$PREF_UID_FILE"

  _clean_ipt_chain iptables filter PDM_UU_GUARD
  app_rules_apply || return 1
  return "$failed"
}

fw_direct_apps_clear() {
  app_rules_clear
  _p=$(cat "$PREF_UID_FILE" 2>/dev/null)
  fw_delete_uid_rules "$_p"
  rm -f "$PREF_UID_FILE"
  _clean_ipt_chain iptables filter PDM_UU_GUARD
}

# Clean only rules recorded by an earlier Phone DNS Manager release.
fw_remove_old_ip_split() {
  local pref
  pref=$(cat "$PREF_CN_FILE" 2>/dev/null) || return 0
  ip -4 rule del pref "$pref" fwmark 0x20000000/0x20000000 lookup "$PDM_DIRECT_TABLE" 2>/dev/null
  ip -4 rule del pref "$pref" fwmark 0x04000000/0x04000000 lookup "$PDM_DIRECT_TABLE" 2>/dev/null
  command -v nft >/dev/null 2>&1 && nft delete table inet pdm 2>/dev/null
  rm -f "$PREF_CN_FILE"
}

# One policy rule for unbound app sockets. Never override explicit network selection.
smart_rule() {
  ip -4 rule "$1" pref 9590 fwmark 0/0x10000 uidrange 10000-2147483646 lookup 1616
}

smart_active() {
  [ -f "$RUN_DIR/smart.owner" ] && ip -4 rule show pref 9590 lookup 1616 | grep -q 'uidrange 10000-2147483646'
}

smart_healthy() {
  smart_active && [ "$(iprt -4 route show table 1616 proto 242 | grep -cv '^default')" -ge 4138 ]
}

smart_dns_clear() {
  local addr
  [ -f "$RUN_DIR/smart.dns" ] || return 0
  while read -r addr; do
    ip -4 rule del pref 9591 to "$addr" uidrange 0-0 lookup 1616 2>/dev/null
  done < "$RUN_DIR/smart.dns"
  rm -f "$RUN_DIR/smart.dns"
}

smart_dns_apply() {
  local addr
  smart_dns_clear
  [ -z "$(ip -4 rule show pref 9591)" ] || return 1
  for addr in $(printf '%s' "$CHINA_DNS" | tr ',' ' '); do
    addr=$(printf '%s' "$addr" | cut -d: -f1)
    printf '%s\n' "$addr" >> "$RUN_DIR/smart.dns" || return 1
    ip -4 rule add pref 9591 to "$addr" uidrange 0-0 lookup 1616 || return 1
  done
}

smart_clear() {
  smart_dns_clear
  [ -f "$RUN_DIR/smart.owner" ] || return 0
  if smart_active; then smart_rule del || return 1; fi
  iprt -4 route flush table 1616 proto 242 || return 1
  rm -f "$RUN_DIR/smart.owner"
}

# 判定旧出口路由是否仍然真实可用（纯事实检查，无时间/循环）：
# 接口还在 + 有全局 IPv4 + table1616 路由完整 = 现有直连路由无需重建。
_owner_route_alive() {
  local owner="$1" dev gw
  dev=${owner%%|*}; gw=${owner##*|}
  case "$dev" in ''|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
  ip link show "$dev" >/dev/null 2>&1 || return 1
  ip -4 addr show dev "$dev" scope global 2>/dev/null | grep -q 'inet ' || return 1
  [ "$(iprt -4 route show table 1616 proto 242 | grep -cv '^default')" -ge 4138 ] || return 1
  if [ -n "$gw" ]; then
    # 网关可达性：用已有路由表做一次性 arp/neigh 判断，不主动 ping（省资源）
    ip -4 neigh show dev "$dev" 2>/dev/null | grep -q "^$gw " || return 1
  fi
  # 旧接口若已无任何 default 路由（系统已把它从活跃出口切走，如连上
  # WiFi 后蜂窝被关闭），即使接口还挂着有 IP 也必须判死，否则会跳过
  # 重建、1616 网段滞留死接口导致国内流量黑洞。双网并存时两边都有
  # default，保持原有"接口活着即保留"的回摆保护行为。
  ip -4 route show table all 2>/dev/null | grep -q "default .* dev $dev " || return 1
  return 0
}

# VPN 出口表（table1617）：旁路由网关出口。gw-map 激活且 vpn_gw 可达时
# 提供 default via vpn_gw，供 vpn 模式 APP 在内核隧道不可用时使用。
fw_vpn_table_update() {
  if [ "${GW_MAP_ACTIVE:-0}" != 1 ] || [ -z "$VPN_GW" ] || [ -z "$UPLINK_DEV" ]; then
    iprt -4 route flush table 1617 2>/dev/null
    return 0
  fi
  if [ "${GW_DEFAULT:-0}" = 1 ]; then
    iprt -4 route replace default via "$VPN_GW" dev "$UPLINK_DEV" table 1617 proto 242 2>/dev/null
  else
    iprt -4 route flush table 1617 2>/dev/null
  fi
}

smart_apply() {
  local list="$MODDIR/bin/china-v4.txt" batch="$RUN_DIR/cn.batch.$$" key n
  [ -n "$UPLINK_DEV" ] || { smart_clear; return 1; }
  key="$UPLINK_DEV|$UPLINK_GW"
  if [ -f "$RUN_DIR/smart.owner" ]; then
    local old_owner
    old_owner=$(cat "$RUN_DIR/smart.owner" 2>/dev/null)
    if [ "$old_owner" = "$key" ] && smart_active &&
       [ "$(iprt -4 route show table 1616 proto 242 | grep -cv '^default')" -ge 4138 ]; then return 0; fi
    # 基于真实事实判定，而非时间/猜测：
    # 走动/信号波动时 Android 会把默认出口短暂切到蜂窝，但 WiFi 接口往往
    # 仍在、仍有 IP、网关仍可达。这种情况下 table 1616 里指向旧出口的
    # 4138 条路由依然有效，无需 flush+重建（那正是走动卡顿的根因）。
    # 只有当旧出口确实不可用（接口消失/无 IP/网关不可达/路由不全）时才重建。
    # 注意：保留路由时必须保持 owner 不变——owner 反映的是 table1616
    # 路由真实的 next-hop，改了它却没改路由会让 owner 撒谎、后续判定错乱。
    if [ "$old_owner" != "$key" ] && _owner_route_alive "$old_owner"; then
      return 0
    fi
    smart_clear || return 1
  fi
  [ -z "$(ip -4 rule show pref 9590)" ] && [ -z "$(ip -4 rule show lookup 1616)" ] &&
    [ -z "$(iprt -4 route show table 1616)" ] || return 1
  [ "$(sha256sum "$list" | cut -d " " -f1)" = "f57818a83f7b096d6a0acaa3707c8d6ff1716f81ab7e4da3f8703abe4e75b4bc" ] || return 1
  awk -v dev="$UPLINK_DEV" -v gw="$UPLINK_GW" '{
    print "route add " $1 (gw ? " via " gw : "") " dev " dev (gw ? " onlink" : "") " table 1616 proto 242"
  }' "$list" > "$batch" || return 1
  printf '%s\n' "$key" > "$RUN_DIR/smart.owner" || return 1
  iprt -4 -batch "$batch" 2>>"$LOG_FILE"
  n=$?
  rm -f "$batch"
  if [ "$n" = 0 ] && [ "$(iprt -4 route show table 1616 proto 242 | grep -cv '^default')" -ge 4138 ] &&
     smart_rule add && smart_active; then return 0; fi
  smart_clear
  return 1
}

fw_teardown_all() {
  play_clear
  smart_clear
  fw_remove_boot_chain
  if [ "$1" = reject_wan ]; then fw_ipv6_block_on || return 1; else fw_ipv6_block_off; fi
  fw_ipv6_dns_block_off
  fw_dot_guard_off
  fw_doh_guard_off
  fw_direct_apps_clear
  fw_remove_old_ip_split
  _clean_ipt_chain iptables nat PDM_DNS_NAT
  _clean_ipt_chain ip6tables nat PDM6_DNS_NAT
  _clean_ipt_chain iptables nat PDM_FAILOPEN
  _clean_ipt_chain iptables mangle PDM_DNS_MARK
  direct_clear_owned
}
