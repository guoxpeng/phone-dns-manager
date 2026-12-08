#!/system/bin/sh
# integrity-guard.sh -- Play Integrity 自愈守护 (X/Google 登录认证)
#
# 背景 (2026-11-26 实测):
#   本机 TEE 损坏 (tee_status=teeBroken=true, Key Attestation 显示 AOSP 软件证书),
#   必须靠 TEESimulator + 有效硬件 keybox 才能让 X App 的 Play Integrity 通过。
#   之前失败的根因: ① keybox 是 2026-01-08 就过期的软件 keybox;
#                    ② PIF 的 spoofProvider=true / spoofVendingSdk=true 与硬件 keybox 冲突。
#   修好后 X 登录成功。本脚本把这两项固化, 并在 keybox 临期时自动更换, 防止再次掉登录。
#
# 功能:
#   1) 每 CHECK_INTERVAL 秒检查: PIF 配置正确、keybox 有效且未过期、TEESimulator 在跑
#   2) keybox 叶证书剩余 < RENEW_DAYS 天 -> 从 GitHub 拉新的, 校验有效期/结构/CRL 后替换
#   3) 替换后重启 TEESimulator + DroidGuard, 让新 key 立即生效 (不重启手机)
#   4) 全程记录日志, 可用 "sh ... check" 手动执行一次

MOD=/data/adb/modules/kernel-vpn-tether
KB=/data/adb/tricky_store/keybox.xml
KBBAK=/data/adb/tricky_store/keybox.xml.kvtbak
PIF=/data/adb/pif.prop
PIFM=/data/adb/modules/playintegrityfix/pif.prop
LOG=/data/adb/kvt-integrity.log
STATE=/data/adb/kvt-integrity.state

# yurikey 的 key 文件是 base64 编码的 keybox.xml; 持续更新, 到期前会换新证书
KB_URL="https://raw.githubusercontent.com/Yurii0307/yurikey/main/key"
CRL_URL="https://android.googleapis.com/attestation/status"
CHECK_INTERVAL=21600     # 6 小时
RENEW_DAYS=14            # 叶证书剩余不足 14 天就换
TMP=/data/local/tmp/kvt-kb
DISABLE=/data/adb/kvt-integrity.disable

# 用户要求：keybox 保留但不启用。touch 这个标记后守护完全停用，
# 不会再自动拉新 keybox / 替换证书（仅 log 子命令仍可用）。
if [ -f "$DISABLE" ] && [ "$1" != "log" ]; then
  exit 0
fi

log() { printf '%s %s\n' "$(date '+%m-%d %H:%M:%S')" "$*" >> "$LOG" 2>/dev/null; }

# 从 keybox.xml 里取叶证书(第一张 CERTIFICATE)的 notAfter, 输出 Unix 秒
# Android 无 openssl: DER 里 UTCTime 是明文 "YYMMDDhhmmssZ", base64 解码后直接 grep
kb_expiry() {
  _f="$1"
  [ -f "$_f" ] || return 1
  # 取第一个证书块 -> base64 解码 -> 找 notAfter (第二个时间字段)
  _b64=$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$_f" 2>/dev/null \
         | grep -vE 'BEGIN|END' | tr -d ' \n\r')
  [ -n "$_b64" ] || return 1
  printf '%s' "$_b64" | base64 -d > "$TMP.cer" 2>/dev/null || return 1
  # DER 里时间格式 YYMMDDhhmmssZ 或 YYYYMMDDhhmmssZ; 第二个是 notAfter
  _t=$(grep -aoE '[0-9]{12,14}Z' "$TMP.cer" 2>/dev/null | sed -n '2p')
  [ -n "$_t" ] || return 1
  _len=${#_t}
  if [ "$_len" -ge 15 ]; then
    # GeneralizedTime: YYYYMMDDhhmmssZ
    _yr=$(printf '%s' "$_t" | cut -c1-4)
    _mo=$(printf '%s' "$_t" | cut -c5-6)
    _da=$(printf '%s' "$_t" | cut -c7-8)
    _hh=$(printf '%s' "$_t" | cut -c9-10)
    _mi=$(printf '%s' "$_t" | cut -c11-12)
    _ss=$(printf '%s' "$_t" | cut -c13-14)
  else
    # UTCTime: YYMMDDhhmmssZ  (本 keybox 就是这种, 例 261201021913Z = 2026-12-01 02:19:13)
    _yy=$(printf '%s' "$_t" | cut -c1-2)
    _yr="20$_yy"
    _mo=$(printf '%s' "$_t" | cut -c3-4)
    _da=$(printf '%s' "$_t" | cut -c5-6)
    _hh=$(printf '%s' "$_t" | cut -c7-8)
    _mi=$(printf '%s' "$_t" | cut -c9-10)
    _ss=$(printf '%s' "$_t" | cut -c11-12)
  fi
  # toybox date 必须吃 YYYY-MM-DD, 传 YYYYMMDD 会被当时间戳解析成 2001 年
  _ds=$(date -d "$_yr-$_mo-$_da" +%s 2>/dev/null) || return 1
  # 去掉前导 0, 否则算术表达式按八进制解析 (08/09 会失败)
  _hh=$((10#$hh)); _mi=$((10#$mi)); _ss=$((10#$ss))
  echo $(( _ds + _hh*3600 + _mi*60 + _ss ))
}

# 校验 keybox 结构: 必须有私钥 + 至少2张证书
kb_struct_ok() {
  _f="$1"
  [ -f "$_f" ] || return 1
  grep -q 'BEGIN.*PRIVATE KEY' "$_f" 2>/dev/null || return 1
  _n=$(grep -c 'BEGIN CERTIFICATE' "$_f" 2>/dev/null)
  [ "$_n" -ge 2 ] 2>/dev/null || return 1
  return 0
}

# 校验叶证书序列号是否已被 Google 撤销
kb_revoked() {
  _f="$1"
  [ -f "$CRL_CACHE" ] || curl -sL --max-time 20 "$CRL_URL" -o "$CRL_CACHE" 2>/dev/null
  [ -f "$CRL_CACHE" ] || return 1   # 拿不到 CRL 时不阻断(保守)
  _b64=$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$_f" 2>/dev/null \
         | grep -vE 'BEGIN|END' | tr -d ' \n\r')
  printf '%s' "$_b64" | base64 -d > "$TMP.cer" 2>/dev/null || return 1
  # DER SEQUENCE 头的第二个字段是 serial: 找首个小整数后的 16~20 字节 hex
  _sn=$(xxd -p "$TMP.cer" 2>/dev/null | tr -d '\n' | grep -oE '^3082[0-9a-f]{4}0201[0-9a-f]{2}[0-9a-f]{16,40}' | head -1 | sed -E 's/.*0201[0-9a-f]{2}//')
  [ -z "$_sn" ] && return 1
  grep -q "\"$_sn\"" "$CRL_CACHE" 2>/dev/null && return 0
  return 1
}

CRL_CACHE=/data/adb/kvt-crl.json

# 修正 PIF 配置 (硬件 keybox 必须 spoofProvider=false; Android13+ 不能 spoofVendingSdk)
fix_pif() {
  _changed=0
  for f in "$PIF" "$PIFM"; do
    [ -f "$f" ] || continue
    grep -q '^spoofProvider=false' "$f" 2>/dev/null || { sed -i 's/^spoofProvider=.*/spoofProvider=false/' "$f"; _changed=1; }
    grep -q '^spoofVendingSdk=false' "$f" 2>/dev/null || { sed -i 's/^spoofVendingSdk=.*/spoofVendingSdk=false/' "$f"; _changed=1; }
  done
  if [ "$_changed" = "1" ]; then
    log "PIF 配置已修正: spoofProvider=false spoofVendingSdk=false"
    return 1   # 通知调用方需要重认证
  fi
  return 0
}

# 下载并校验新 keybox, 成功则替换到 $1
fetch_keybox() {
  _dst="$1"
  curl -sL --max-time 40 "$KB_URL" -o "$TMP.enc" 2>/dev/null || return 1
  [ $(stat -c %s "$TMP.enc" 2>/dev/null || echo 0) -gt 1000 ] || return 1
  base64 -d "$TMP.enc" > "$TMP.xml" 2>/dev/null || cp -f "$TMP.enc" "$TMP.xml"
  kb_struct_ok "$TMP.xml" || { log "拉取的 keybox 结构无效"; return 1; }
  _exp=$(kb_expiry "$TMP.xml") || { log "拉取的 keybox 证书无法解析"; return 1; }
  _now=$(date +%s)
  _left=$(( (_exp - _now) / 86400 ))
  [ "$_left" -lt 1 ] && { log "拉取的 keybox 已过期(剩 $_left 天)"; return 1; }
  kb_revoked "$TMP.xml" && { log "拉取的 keybox 已被 Google 撤销"; return 1; }
  # 和当前的完全一样就别换(避免源站未更新时反复重启认证链路)
  if [ -f "$_dst" ] && cmp -s "$TMP.xml" "$_dst" 2>/dev/null; then
    log "源站 keybox 与当前相同(剩 $_left 天), 无需更换"
    return 2
  fi
  cp -f "$TMP.xml" "$_dst" 2>/dev/null || return 1
  chmod 644 "$_dst" 2>/dev/null
  log "已更新 keybox: 叶证书剩余 $_left 天"
  return 0
}

# 重启认证链路 (不重启手机, 不影响其它模块)
reauth() {
  kill -9 $(pidof TEESimulator 2>/dev/null) 2>/dev/null
  sleep 3
  # supervisor 会自动拉起; 兜底手动拉
  if ! pidof TEESimulator >/dev/null 2>&1; then
    setsid /data/adb/modules/tricky_store/supervisor \
      /data/adb/modules/tricky_store/daemon /data/adb/modules/tricky_store \
      </dev/null >/dev/null 2>&1 &
    sleep 3
  fi
  kill -9 $(pidof com.google.android.gms.unstable 2>/dev/null) 2>/dev/null
  log "认证链路已重启 (TEESimulator + DroidGuard)"
}

check_once() {
  log "--- 自检开始 ---"

  # 1) PIF 配置自愈
  fix_pif && _pif_ok=1 || _pif_ok=0

  # 2) keybox 结构 + 有效期
  _need_new=0
  if ! kb_struct_ok "$KB"; then
    log "keybox 结构无效, 需要更新"
    _need_new=1
  else
    _exp=$(kb_expiry "$KB")
    if [ -n "$_exp" ]; then
      _left=$(( ($(date +%s) - _exp) / -86400 ))
      log "当前 keybox 叶证书剩余 $_left 天"
      [ "$_left" -lt 3 ] && log "警告: keybox 剩 $_left 天即到期! 若源站不更新,X/Google登录可能失败"
      [ "$_left" -lt "$RENEW_DAYS" ] && _need_new=1
    else
      log "无法解析 keybox 有效期, 需要更新"
      _need_new=1
    fi
  fi

  # 3) 需要更新则拉取并替换
  if [ "$_need_new" = "1" ]; then
    [ -f "$KB" ] && cp -f "$KB" "$KBBAK" 2>/dev/null
    fetch_keybox "$KB"
    _fr=$?
    if [ "$_fr" = "0" ]; then
      _pif_ok=0   # keybox 真的换了, 必须重认证
    elif [ "$_fr" = "2" ]; then
      log "源站尚无更新版 keybox, 本轮跳过(下轮再试)"
    else
      log "更新失败, 保留原 keybox"
    fi
  fi

  # 4) 配置或 keybox 变化时重认证
  [ "$_pif_ok" = "0" ] && reauth

  # 5) TEESimulator 存活检查
  pidof TEESimulator >/dev/null 2>&1 || { log "TEESimulator 不在, 重启"; reauth; }

  date +%s > "$STATE" 2>/dev/null
  log "--- 自检完成 ---"
}

case "$1" in
  check)
    check_once
    ;;
  force)
    cp -f "$KB" "$KBBAK" 2>/dev/null
    fetch_keybox "$KB" && reauth || log "强制更新失败"
    ;;
  log)
    tail -40 "$LOG" 2>/dev/null
    ;;
  *)
    # 守护模式: 启动后先等开机完成, 然后每 6 小时自检
    i=0
    while [ "$(getprop sys.boot_completed)" != "1" ] && [ $i -lt 100 ]; do
      sleep 3; i=$((i+1))
    done
    sleep 20   # 等 TEESimulator / GMS 都起来
    log "integrity-guard 启动 pid=$$ 间隔=${CHECK_INTERVAL}s"
    while :; do
      check_once
      sleep "$CHECK_INTERVAL"
    done
    ;;
esac
