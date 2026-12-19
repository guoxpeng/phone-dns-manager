#!/system/bin/sh
# lib/common.sh -- 公共路径、安全配置读写（禁止 source 外部数据）、日志轮转与锁工具

MODDIR="${MODDIR:-/data/adb/modules/phone-dns-manager}"
DATA_DIR="/data/adb/pdm"
PATH="$MODDIR/bin:$PATH"
export PATH
CFG_DIR="$DATA_DIR/config"
RULE_DIR="$DATA_DIR/rules"
RUN_DIR="$DATA_DIR/runtime"
LOG_DIR="$DATA_DIR/logs"
BAK_DIR="$DATA_DIR/backup"

HOME_DNS="$CFG_DIR/home-dot"
HOME_RESOLVER="$CFG_DIR/home-resolver"
HOME_PIN="$CFG_DIR/home-exit.id"
APP_MODES="$RULE_DIR/app-modes.txt"
APP_RULES="$RULE_DIR/app-routes.tsv"
MAIN_CONF="$CFG_DIR/main.conf"
KERNEL_VPN_INTENT="$CFG_DIR/kernel-vpn"
VPN_CUT_SWITCH="$CFG_DIR/vpn-cut-switch"
HOME_WIFI_FILE="$RULE_DIR/home-wifi.txt"
DIRECT_APPS_FILE="$RULE_DIR/direct-apps.txt"
CUSTOM_DOMAINS_FILE="$RULE_DIR/custom-cn-domains.txt"
GW_MAP_FILE="$CFG_DIR/gw-map.txt"
VPN_DOMAINS_FILE="$RULE_DIR/vpn-domains.txt"

DISABLED_FLAG="$DATA_DIR/disabled"
LOG_FILE="$LOG_DIR/pdm.log"
STATUS_FILE="$RUN_DIR/status.kv"
FP_FILE="$RUN_DIR/applied.fp"
WAKE_FIFO="$RUN_DIR/wake.fifo"
APPLY_LOCK="$RUN_DIR/apply.lock"
LOOP_LOCK="$RUN_DIR/loop.lock"
MON_PID_FILE="$RUN_DIR/ipmon.pid"
PREF_UID_FILE="$RUN_DIR/pref_uid"
PREF_CN_FILE="$RUN_DIR/pref_cn"

# 独立路由表与高位单比特 fwmark（不覆盖 Android netd / Tailscale / Magic V2Ray 的低位标记）
PDM_DIRECT_TABLE=1615

ip() { /system/bin/ip "$@"; }

ensure_dirs() {
  umask 077
  mkdir -p "$CFG_DIR" "$RULE_DIR" "$RUN_DIR" "$LOG_DIR" "$BAK_DIR"
}


# 安全纯文本键值读取（绝不使用 . / source 执行文件，彻底杜绝 Root 命令注入）
kv_get() {
  _file="$1"
  _key="$2"
  [ -f "$_file" ] || return 0
  awk -v k="$_key" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      idx = index($0, "=")
      if (idx > 1) {
        key = substr($0, 1, idx - 1)
        if (key == k) {
          val = substr($0, idx + 1)
          gsub(/\r$/, "", val)
          if (substr(val, 1, 1) == "\"" && substr(val, length(val), 1) == "\"") {
            val = substr(val, 2, length(val) - 2)
          }
          print val
          exit
        }
      }
    }
  ' "$_file" 2>/dev/null
}

# 清理不可信字符串中的换行与控制字符（用于安全落盘）
sanitize_line() {
  printf '%s' "$1" | /system/bin/toybox tr '\r\n\t' '   ' |
    LC_ALL=C /system/bin/toybox tr -d '[:cntrl:]'
}

valid_upstreams() {
  printf '%s\n' "$2" | awk -F, -v mode="$1" '
    function ipv4(ip, octet, i) {
      if (split(ip, octet, ".") != 4) return 0
      for (i=1;i<=4;i++) if (octet[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || octet[i]>255) return 0
      return 1
    }
    NR==1 && NF>0 && NF<=8 {
      for (i=1;i<=NF;i++) {
        endpoint=$i
        if (mode=="trusted") {
          if (endpoint !~ /^tls:\/\/[a-zA-Z0-9.-]+@[0-9.]+(#[0-9]+)?$/) exit 1
          sub(/^tls:\/\/[^@]+@/, "", endpoint)
          if (index(endpoint,"#")) {
            split(endpoint, pair, "#")
            if (pair[2]<1 || pair[2]>65535) exit 1
            endpoint=pair[1]
          }
        }
        if (!ipv4(endpoint)) exit 1
      }
      ok=1
    }
    END { if (!ok || NR!=1) exit 1 }
  '
}

load_config() {
  CHINA_DNS=$(kv_get "$MAIN_CONF" CHINA_DNS | sed 's#udp://##g;s/[[:space:]]//g')
  valid_upstreams domestic "$CHINA_DNS" || CHINA_DNS="223.5.5.5,119.29.29.29,114.114.114.114"
  TRUST_DNS=$(kv_get "$MAIN_CONF" TRUST_DNS | tr -d ' ')
  if [ "$TRUST_DNS" = "tls://1.1.1.1" ]; then TRUST_DNS="tls://cloudflare-dns.com@1.1.1.1"; fi
  valid_upstreams trusted "$TRUST_DNS" || TRUST_DNS="tls://cloudflare-dns.com@1.1.1.1"
  CHINADNS_PORT=$(kv_get "$MAIN_CONF" CHINADNS_PORT)
  case "$CHINADNS_PORT" in ''|5353|*[!0-9]*|0*|??????*) CHINADNS_PORT=65353 ;; esac
  if [ "$CHINADNS_PORT" -lt 1024 ] || [ "$CHINADNS_PORT" -gt 65535 ]; then CHINADNS_PORT=65353; fi
  VPN_HAS_IPV6=$(kv_get "$MAIN_CONF" VPN_HAS_IPV6); [ -n "$VPN_HAS_IPV6" ] || VPN_HAS_IPV6="0"
  MAGIC_V2RAY_DNS_TAKEOVER=$(kv_get "$MAIN_CONF" MAGIC_V2RAY_DNS_TAKEOVER); [ -n "$MAGIC_V2RAY_DNS_TAKEOVER" ] || MAGIC_V2RAY_DNS_TAKEOVER="0"
  DNS_DOH_FALLBACK=$(kv_get "$MAIN_CONF" DNS_DOH_FALLBACK)
  [ "$DNS_DOH_FALLBACK" = 0 ] || DNS_DOH_FALLBACK=1
  [ "$VPN_HAS_IPV6" = 1 ] || VPN_HAS_IPV6=0
  [ "$MAGIC_V2RAY_DNS_TAKEOVER" = 1 ] || MAGIC_V2RAY_DNS_TAKEOVER=0
}

save_config() {
  ensure_dirs
  _tmp="$MAIN_CONF.tmp.$$"
  {
    echo "# Phone DNS Manager Next 主配置"
    printf 'CHINA_DNS=%s\n' "$(sanitize_line "${CHINA_DNS:-223.5.5.5,119.29.29.29,114.114.114.114}")"
    printf 'TRUST_DNS=%s\n' "$(sanitize_line "${TRUST_DNS:-tls://cloudflare-dns.com@1.1.1.1}")"
    printf 'CHINADNS_PORT=%s\n' "$(sanitize_line "${CHINADNS_PORT:-65353}")"
    printf 'VPN_HAS_IPV6=%s\n' "${VPN_HAS_IPV6:-0}"
    printf 'MAGIC_V2RAY_DNS_TAKEOVER=%s\n' "${MAGIC_V2RAY_DNS_TAKEOVER:-0}"
    printf 'DNS_DOH_FALLBACK=%s\n' "${DNS_DOH_FALLBACK:-1}"
  } > "$_tmp"
  mv -f "$_tmp" "$MAIN_CONF" && chmod 600 "$MAIN_CONF"
}

pdm_log() {
  ensure_dirs
  if [ -f "$LOG_FILE" ]; then
    _sz=$(wc -c < "$LOG_FILE" 2>/dev/null)
    if [ "${_sz:-0}" -gt 131072 ]; then
      tail -n 200 "$LOG_FILE" > "$LOG_FILE.tmp" 2>/dev/null && mv -f "$LOG_FILE.tmp" "$LOG_FILE"
    fi
  fi
  printf '%s %s\n' "$(date '+%m-%d %H:%M:%S')" "$(sanitize_line "$*")" >> "$LOG_FILE" 2>/dev/null
}


# 锁持有者必须是本模块进程：/proc/$pid 存在不等于锁仍归原主。
# Android PID 回收极快，原实现只判断 /proc/$pid 是否存在，导致持有者
# 退出后 PID 被无关进程复用时锁永远无法回收，event-loop 启动即退出、
# 模块整体静默停摆（本次故障根因）。
_pdm_owner_alive() {
  local pid="$1" cmd
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  [ -d "/proc/$pid" ] || return 1
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
  case "$cmd" in *"/phone-dns-manager/"*) return 0 ;; esac
  return 1
}

acquire_lock() {
  local dir="$1" pid
  if ! mkdir "$dir" 2>/dev/null; then
    pid=$(cat "$dir/pid" 2>/dev/null)
    if _pdm_owner_alive "$pid"; then return 1; fi
    if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
      pdm_log "回收被其他进程复用的锁 ${dir##*/} (pid=$pid)"
    fi
    rm -f "$dir/pid"; rmdir "$dir" 2>/dev/null
    mkdir "$dir" 2>/dev/null || return 1
  fi
  echo "$$" > "$dir/pid"
}

release_lock() {
  _ldir="$1"
  [ "$(cat "$_ldir/pid" 2>/dev/null)" = "$$" ] || return 0
  rm -f "$_ldir/pid"; rmdir "$_ldir" 2>/dev/null
}

config_revision() {
  local file
  for file in "$HOME_RESOLVER" "$HOME_DNS" "$HOME_PIN" "$APP_MODES" "$APP_RULES" "$MAIN_CONF" "$HOME_WIFI_FILE" "$GW_MAP_FILE" "$VPN_DOMAINS_FILE" "$DIRECT_APPS_FILE" "$CUSTOM_DOMAINS_FILE"; do
    if [ -f "$file" ]; then cksum < "$file"; else printf 'missing\n'; fi
  done
}

notify_loop() {
  local owner
  [ -p "$WAKE_FIFO" ] || return 1
  owner=$(cat "$LOOP_LOCK/pid" 2>/dev/null)
  # 与 acquire_lock 同源判定：PID 被复用时 kill -0 仍成功，
  # 会把事件写进一个无人读取的 FIFO，配置变更永远无法生效。
  _pdm_owner_alive "$owner" || return 1
  timeout -k 1 2 sh -c 'printf "pdm:%s\n" "$1" 1<>"$2"' sh "${1:-config}" "$WAKE_FIFO"
}
fresh() {
  [ ! -f "$DISABLED_FLAG" ] && { [ -z "$GEN" ] || [ "$(cat "$RUN_DIR/generation" 2>/dev/null)" = "$GEN" ]; }
}

# 上行链路最小上下文指纹：只含"决定分流规则该怎么建"的字段。
# 走动/信号波动时 UPLINK_DEV/GW 会短暂变化再回摆，用它判断"网络其实没变"。
# policy 与 reconcile 共用同一定义，避免字段漂移导致比对失效。
uplink_fp() {
  printf '%s' "$UPLINK_DEV|$UPLINK_GW|$UPLINK_ADDRS|$WIFI_SSID|$WIFI_BSSID|$IS_HOME_WIFI|$HOME_WIFI_VPN|$SUB_ID|$SIM_SLOT|$SIM_REGION|$ROAMING|$IS_CAPTIVE|$VPN_CORE|$VPN_DEV|$VPN_IPV6_READY|$PRIVATE_DNS_MODE|$CN_GW|$VPN_GW|$ACTIVE_GW|$(test -f "$RUN_DIR/crash-stop" && echo stop)|$(test -f "$RUN_DIR/no-monitor" && echo offline)" | cksum
}
settings() { timeout -k 1 3 /system/bin/settings "$@"; }
dumpsys() { timeout -k 1 4 /system/bin/dumpsys "$@"; }
json_esc() {
  sanitize_line "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}
