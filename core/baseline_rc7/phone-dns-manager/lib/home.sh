#!/system/bin/sh
# Explicit opt-in for a single app. The router remains responsible for WAN egress.
home_id() {
  timeout -k 1 4 /data/adb/ksu/bin/tailscale status --json 2>/dev/null | awk '
    /"ExitNodeStatus": *\{/ {inside=1;next}
    inside && /"ID":/ {gsub(/[",]/,"",$2); id=$2}
    inside && /"Online": true/ {up=1}
    inside && /^  }/ {if(up && id~/^[a-zA-Z0-9_-]+$/) print id; exit}'
}
home_observing() {
  local pid
  pid=$(cat "$RUN_DIR/ipn.pid" 2>/dev/null) || return 1
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fxq watch-ipn
}
home_drop_path() {
  [ -f "$RUN_DIR/home.allow" ] || return 0
  local uid
  uid=$(cat "$RUN_DIR/home.allow")
  ip -4 rule del pref 9300 uidrange "$uid-$uid" lookup 52 2>/dev/null
  rm -f "$RUN_DIR/home.allow"
}
home_clear() {
  _clean_ipt_chain iptables mangle PDM_UU_HOME || :
  local uid family
  home_drop_path
  for family in 4 6; do
    [ -s "$RUN_DIR/home.block$family" ] || continue
    uid=$(cat "$RUN_DIR/home.block$family")
    ip "-$family" rule del pref 9301 uidrange "$uid-$uid" prohibit 2>/dev/null
    rm -f "$RUN_DIR/home.block$family"
  done
  echo inactive > "$RUN_DIR/home.status"
}
home_apply() {
  local uid family expected
  if [ "$CUR_STATE" != P1 ] && [ "$CUR_STATE" != P2 ]; then home_clear; return 0; fi
  if [ ! -s "$HOME_PIN" ] || [ -f "$DISABLED_FLAG" ] || ! grep -Fxq com.netease.uuremote "$DIRECT_APPS_FILE"; then
    home_clear; return 0
  fi
  expected=$(cat "$HOME_PIN")
  if [ "$NODE_ID" != "$expected" ]; then
    home_clear
    echo inactive > "$RUN_DIR/home.status"
    return 0
  fi
  uid=$(resolve_pkg_uids com.netease.uuremote | head -1)
  case "$uid" in ''|*[!0-9]*) home_clear; echo unsupported > "$RUN_DIR/home.status"; return 1 ;; esac
  [ "$uid" -lt 100000 ] || { home_clear; echo unsupported > "$RUN_DIR/home.status"; return 1; }
  if [ -f "$RUN_DIR/home.block4" ] && [ "$(cat "$RUN_DIR/home.block4")" != "$uid" ]; then home_clear; fi
  expected=$(cat "$HOME_PIN")
  for family in 4 6; do
    if [ -s "$RUN_DIR/home.block$family" ] && ip "-$family" rule show pref 9301 | grep -q "uidrange $uid-$uid.*prohibit"; then continue; fi
    if [ -n "$(ip "-$family" rule show pref 9301)" ] || ! ip "-$family" rule add pref 9301 uidrange "$uid-$uid" prohibit; then
      home_drop_path
      echo unsupported > "$RUN_DIR/home.status"; return 1
    fi
    echo "$uid" > "$RUN_DIR/home.block$family"
  done
  if [ "$NODE_ID" != "$expected" ] || ! home_observing || [ -f "$RUN_DIR/no-monitor" ] ||
     { [ "$_lockdown" != 0 ] && [ "$_lockdown" != null ]; }; then
    home_drop_path
    echo blocked > "$RUN_DIR/home.status"; return 0
  fi
  if ! iprt -4 route show table 52 default | grep -q '^default dev tailscale0'; then
    home_drop_path; echo blocked > "$RUN_DIR/home.status"; return 0
  fi
  if ! iptables -w 2 -t mangle -C OUTPUT -j PDM_UU_HOME 2>/dev/null; then
    _clean_ipt_chain iptables mangle PDM_UU_HOME || :
    if ! {
      iptables -w 2 -t mangle -N PDM_UU_HOME &&
      iptables -w 2 -t mangle -A PDM_UU_HOME -m owner --uid-owner "$uid" -o tailscale0 -j DSCP --set-dscp 30 &&
      iptables -w 2 -t mangle -I OUTPUT 1 -j PDM_UU_HOME
    }; then
      home_drop_path
      echo unsupported > "$RUN_DIR/home.status"
      return 1
    fi
  fi
  if [ ! -s "$RUN_DIR/home.allow" ] || ! ip -4 rule show pref 9300 | grep -q "uidrange $uid-$uid.*lookup 52"; then
    if [ -n "$(ip -4 rule show pref 9300)" ] || ! ip -4 rule add pref 9300 uidrange "$uid-$uid" lookup 52; then
      echo blocked > "$RUN_DIR/home.status"; return 1
    fi
    echo "$uid" > "$RUN_DIR/home.allow"
  fi
  echo tunnel > "$RUN_DIR/home.status"
}
home_default_ready() {
  iprt -4 route show table 52 default 2>/dev/null | grep -q '^default dev tailscale0'
}
home_rules_ready() {
  if [ "$(cat "$RUN_DIR/home.status" 2>/dev/null)" = inactive ]; then
    [ -z "$(ip -4 rule show pref 9300)" ] && [ -z "$(ip -4 rule show pref 9301)" ] && [ -z "$(ip -6 rule show pref 9301)" ]
    return $?
  fi
  local uid
  uid=$(cat "$RUN_DIR/home.block4" 2>/dev/null) || return 1
  case "$uid" in ''|*[!0-9]*) return 1 ;; esac
  ip -4 rule show pref 9301 | grep -q "uidrange $uid-$uid.*prohibit" &&
    ip -6 rule show pref 9301 | grep -q "uidrange $uid-$uid.*prohibit" || return 1
  if [ -s "$RUN_DIR/home.allow" ]; then
    ip -4 rule show pref 9300 | grep -q "uidrange $uid-$uid.*lookup 52" || return 1
    iptables -w 2 -t mangle -C OUTPUT -j PDM_UU_HOME 2>/dev/null || return 1
  fi
}
