#!/system/bin/sh
CHINADNS_BIN="$MODDIR/bin/chinadns-ng"
DOH_BIN="$MODDIR/bin/dnsproxy"
CHINADNS_PID_FILE="$RUN_DIR/chinadns.pid"
MERGED_CHNLIST="$RUN_DIR/chnlist.merged.txt"
DNS_CA_FILE="$RUN_DIR/ca-certs.pem"

dns_pid() {
  local pid
  pid=$(cat "$CHINADNS_PID_FILE" 2>/dev/null)
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  case "$(readlink "/proc/$pid/exe" 2>/dev/null)" in
    "$CHINADNS_BIN"|"$DOH_BIN") ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$pid"
}

dns_is_running() {
  [ -n "$(dns_pid)" ]
}

dns_engine() {
  local pid
  pid=$(dns_pid) || return 1
  if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$DOH_BIN" ]; then
    printf 'doh\n'
  else
    printf 'chinadns\n'
  fi
}

dns_prepare_list() {
  [ -s "$MODDIR/bin/chnlist.txt" ] || return 1
  {
    cat "$MODDIR/bin/chnlist.txt"
    [ ! -s "$MODDIR/bin/cn-extra.txt" ] || cat "$MODDIR/bin/cn-extra.txt"
    [ ! -s "$CUSTOM_DOMAINS_FILE" ] || cat "$CUSTOM_DOMAINS_FILE"
  } | tr -d '\r' | grep -E '^([a-zA-Z0-9_][a-zA-Z0-9_-]*\.)*[a-zA-Z0-9-]+$' |
    sort -u > "$MERGED_CHNLIST"
  [ -s "$MERGED_CHNLIST" ]
}

dns_stop_chinadns() {
  _clean_ipt_chain ip6tables nat PDM6_DNS_NAT
  _clean_ipt_chain iptables nat PDM_DNS_NAT
  _clean_ipt_chain iptables mangle PDM_DNS_MARK
  fw_ipv6_dns_block_off
  fw_dot_guard_off
  fw_doh_guard_off
  dns_stop_process
}

dns_stop_process() {
  local pid
  pid=$(dns_pid)
  rm -f "$CHINADNS_PID_FILE"
  [ -n "$pid" ] || return 0
  kill "$pid" 2>/dev/null || return 0
  sleep 0.15
  case "$(readlink "/proc/$pid/exe" 2>/dev/null)" in
    "$CHINADNS_BIN"|"$DOH_BIN") kill -KILL "$pid" 2>/dev/null ;;
  esac
}

dns_nat_is_first() {
  [ "$(ip6tables -w 2 -t nat -S OUTPUT 2>/dev/null | grep '^-A OUTPUT ' | head -n 1)" = '-A OUTPUT -j PDM6_DNS_NAT' ] || return 1
  [ "$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep '^-A OUTPUT ' | head -n 1)" = \
    '-A OUTPUT -j PDM_DNS_NAT' ]
}

dns_install_nat_rules() {
  local list ip proto
  dns_nat_is_first && return 0
  _clean_ipt_chain ip6tables nat PDM6_DNS_NAT
  ip6tables -w 2 -t nat -N PDM6_DNS_NAT || return 1
  _clean_ipt_chain iptables nat PDM_DNS_NAT
  iptables -w 2 -t nat -N PDM_DNS_NAT 2>/dev/null || return 1
  list=$(printf '%s\n' "$CHINA_DNS" | tr ',' '\n')
  for ip in $list; do
    for proto in udp tcp; do
      iptables -w 2 -t nat -A PDM_DNS_NAT -m owner --uid-owner 0 \
        -d "$ip" -p "$proto" --dport 53 -j ACCEPT || return 1
    done
  done
  for proto in udp tcp; do
    ip6tables -w 2 -t nat -A PDM6_DNS_NAT -p "$proto" --dport 53 \
      -j REDIRECT --to-ports "$CHINADNS_PORT" || return 1
    iptables -w 2 -t nat -A PDM_DNS_NAT -p "$proto" --dport 53 \
      -j REDIRECT --to-ports "$CHINADNS_PORT" || return 1
  done
  fw_dot_guard_off
  fw_ipv6_dns_block_off
  fw_doh_guard_off
  _clean_ipt_chain iptables nat PDM_FAILOPEN
  ip6tables -w 2 -t nat -I OUTPUT 1 -j PDM6_DNS_NAT || return 1
  iptables -w 2 -t nat -I OUTPUT 1 -j PDM_DNS_NAT
}

# Fixed A queries test both upstream paths before redirecting application traffic.
dns_probe() {
  local labels seconds="${2:-4}" reply client host=127.0.0.1 rc
  case "$1" in
    domestic) labels='\003www\005baidu\003com'; host=::1 ;;
    trusted) labels='\007example\003com' ;;
    *) return 1 ;;
  esac
  reply=$(mktemp "$RUN_DIR/probe.XXXXXX") || return 1
  mkfifo "$reply.pipe" || { rm -f "$reply"; return 1; }
  exec 9<>"$reply.pipe"
  printf '%b' "\022\064\001\000\000\001\000\000\000\000\000\000${labels}\000\000\001\000\001" > "$reply.query"
  /system/bin/toybox nc -u -n -q "$seconds" -W "$seconds" "$host" "$CHINADNS_PORT" < "$reply.query" >&9 &
  client=$!
  timeout -k 1 "$seconds" dd bs=1 count=12 <&9 > "$reply" 2>/dev/null
  exec 9>&-
  kill "$client" 2>/dev/null
  wait "$client" 2>/dev/null
  rm -f "$reply.pipe" "$reply.query"
  /system/bin/toybox od -An -tu1 -N12 "$reply" |
    awk '$1==18 && $2==52 && $3>=128 && $4%16==0 && ($7*256+$8)>0 { ok=1 } END { exit !ok }'
  rc=$?
  rm -f "$reply"
  return "$rc"
}

# 网络切换瞬间（WiFi/蜂窝/VPN 交替）双路都可能瞬态失败；各补一次
# 带间隔的重试，把抖动与真实故障区分开，避免无谓重启正在工作的解析器。
dns_probe_stable() {
  local sec="${1:-4}" n=0
  dns_probe domestic "$sec" || dns_probe domestic "$sec" || return 1
  until dns_probe trusted "$sec"; do
    n=$((n + 1))
    [ "$n" -lt 2 ] || return 1
    sleep 1
  done
  return 0
}

# Query a domain through chinadns (127.0.0.1:CHINADNS_PORT), return first A record IP.
# Used by vpn_domains_apply to resolve foreign domains for routing.
query_dns() {
  local domain="$1" labels="" part
  [ -n "$domain" ] || return 1
  for part in $(printf '%s' "$domain" | tr '.' ' '); do
    labels="${labels}$(printf '\\%03d' ${#part})$part"
  done
  local q r
  q=$(mktemp "$RUN_DIR/q.XXXXXX") || return 1
  r=$(mktemp "$RUN_DIR/r.XXXXXX") || { rm -f "$q"; return 1; }
  printf '\022\064\001\000\000\001\000\000\000\000\000\000%b\000\000\001\000\001' "$labels" > "$q"
  timeout 4 /system/bin/toybox nc -u -n -q 3 -W 3 127.0.0.1 "${CHINADNS_PORT:-65353}" < "$q" > "$r" 2>/dev/null
  local ip
  ip=$(od -An -tu1 -v "$r" | awk '
    BEGIN { n = 0 }
    { for (i = 1; i <= NF; i++) bytes[n++] = $i }
    END {
      pos = 12
      while (pos < n && bytes[pos] != 0) pos += bytes[pos] + 1
      pos += 5
      while (pos < n) {
        if (bytes[pos] >= 0xc0) { pos += 2 }
        else { while (pos < n && bytes[pos] != 0) pos += bytes[pos] + 1; pos++ }
        if (pos + 10 > n) break
        type = bytes[pos] * 256 + bytes[pos+1]
        rdlen = bytes[pos+8] * 256 + bytes[pos+9]
        pos += 10
        if (type == 1 && rdlen == 4 && pos + 4 <= n) {
          printf "%d.%d.%d.%d", bytes[pos], bytes[pos+1], bytes[pos+2], bytes[pos+3]
          exit
        }
        pos += rdlen
      }
    }
  ')
  rm -f "$q" "$r"
  printf '%s' "$ip"
}

dns_spawn() {
  local logfile="$1"
  shift
  setsid sh -c '
    fifo=$1; pidfile=$2; shift 2
    "$@" &
    child=$!
    # 解析器常驻进程提高存活优先级，避免被 LMK 静默回收后触发 crash-stop
    echo -800 > "/proc/$child/oom_score_adj" 2>/dev/null
    printf "%s\n" "$child" > "$pidfile"
    wait "$child"
    if [ "$(cat "$pidfile" 2>/dev/null)" = "$child" ]; then
      rm -f "$pidfile"
      [ ! -p "$fifo" ] || printf "pdm:resolver-exit\n" 1<>"$fifo"
    fi
  ' sh "$WAKE_FIFO" "$CHINADNS_PID_FILE" "$@" </dev/null >"$logfile" 2>&1 &
}

dns_verify_resolver() {
  local domestic_pid remote_ok=0 tries=0
  sleep 0.3
  dns_is_running || return 1
  dns_probe domestic 6 &
  domestic_pid=$!
  # 网络切换瞬间（WiFi/蜂窝/VPN 交替）隧道尚未重建，走隧道的 trusted(DoT)
  # 探测会瞬时超时。若直接判失败会停掉本可工作的解析器、交还系统 DNS，
  # 且要等下一个外部事件才重试，实测可长达 48 秒无接管。
  # 故对 trusted 做一次有限重试（共 2 次尝试），把瞬态抖动与永久故障区分开；
  # 若仍失败则按原 fail-safe 设计交还系统，由 crash-stop 限制后续重试。
  while [ "$tries" -lt 2 ]; do
    if dns_probe trusted "$1"; then remote_ok=1; break; fi
    tries=$((tries + 1))
    [ "$tries" -lt 2 ] && sleep 1
  done
  # 国内路同样补一次重试：切换瞬间 chinadns 刚拉起、默认路由未稳，单次可能超时。
  wait "$domestic_pid" || dns_probe domestic 6 || return 1
  [ "$remote_ok" = 1 ] && [ ! -f "$DISABLED_FLAG" ] &&
    fresh && dns_is_running && dns_install_nat_rules
}

dns_https_fallback() {
  local upstreams ip
  [ ! -f "$DISABLED_FLAG" ] && [ "$DNS_DOH_FALLBACK" = 1 ] && [ -x "$DOH_BIN" ] || return 1
  upstreams="$RUN_DIR/doh-upstreams.txt"
  {
    if [ -n "$HOME_DNS_ROUTER" ]; then
      echo "$HOME_DNS_ROUTER:15353"
    else
      echo https://1.1.1.1/dns-query
      echo https://1.0.0.1/dns-query
    fi
    for ip in $(printf '%s' "$CHINA_DNS" | tr ',' ' '); do
      awk -v upstream="$ip" 'NF {printf "[/%s/]%s\n", $0, upstream}' "$MERGED_CHNLIST"
    done
  } > "$upstreams" || return 1
  dns_spawn "$RUN_DIR/doh.log" env SSL_CERT_FILE="$DNS_CA_FILE" "$DOH_BIN" \
    -l 127.0.0.1 -l ::1 -p "$CHINADNS_PORT" -u "$upstreams" --cache --timeout=9s --upstream-mode=parallel
  if dns_verify_resolver 13; then
    pdm_log "DNS: 主解析器不可用，备用解析器和国内上游检查通过"
    return 0
  fi
  return 1
}

dns_start_chinadns() {
  local ca_dir domestic
  if dns_is_running; then
    dns_install_nat_rules && return 0
    dns_stop_chinadns
    return 1
  fi
  dns_prepare_list || return 1
  ca_dir=/apex/com.android.conscrypt/cacerts
  [ -d "$ca_dir" ] || ca_dir=/system/etc/security/cacerts
  cat "$ca_dir"/* > "$DNS_CA_FILE" && [ -s "$DNS_CA_FILE" ] || return 1
  if [ -x "$CHINADNS_BIN" ]; then
    domestic="udp://$(printf '%s' "$CHINA_DNS" | sed 's|,|,udp://|g')"
    dns_spawn "$RUN_DIR/chinadns.log" "$CHINADNS_BIN" \
      -b 127.0.0.1 -b ::1 -l "$CHINADNS_PORT" -m "$MERGED_CHNLIST" \
      -c "$domestic" -t "$TRUST_DNS" -d gfw --cert-verify --ca-certs "$DNS_CA_FILE" \
      --timeout-sec 3 --cache 4096
    if dns_verify_resolver 4; then
      pdm_log "DNS: 已通过 DoT 和国内上游检查"
      return 0
    fi
    dns_stop_chinadns
  fi
  fresh || return 1
  dns_https_fallback && return 0
  pdm_log "DNS: 上游或规则检测失败，保留系统 DNS"
  dns_stop_chinadns
  # 主动请求事件引擎重试。切换瞬间上游/隧道可能尚未就绪，若只被动等待
  # 下一个外部事件，实测可长达 48 秒不接管 DNS（期间走系统 DNS 有污染风险）。
  # 重试次数由 event-loop 既有 crashes/crash-stop 限制（>2 次即停），
  # 不会形成无限循环。
  notify_loop resolver-exit 2>/dev/null
  return 1
}

dns_failopen_off() {
  _clean_ipt_chain iptables nat PDM_FAILOPEN
}
