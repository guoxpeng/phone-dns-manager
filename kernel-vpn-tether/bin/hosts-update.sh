#!/system/bin/sh
# hosts-update.sh -- 用 DoH(走VPN 443) 查询国外域名的真实 IP, 生成 hosts 文件
# 解决: 国内DNS/DoT 把 youtube/google/tiktok 等解析成假 IP 的污染问题
# 输出: /data/adb/kvt-hosts  (由 kvt.sh bind-mount 覆盖 /system/etc/hosts)

OUT=/data/adb/kvt-hosts
TMP="$OUT.tmp"
DOH="https://dns.google/resolve"
CURL=/system/bin/curl

# 需要防污染的域名(常见被墙/被污染的国外站)。可按需增删。
DOMAINS="
www.youtube.com
youtube.com
m.youtube.com
youtu.be
www.google.com
google.com
www.google.com.hk
drive.google.com
mail.google.com
maps.google.com
accounts.google.com
www.googleapis.com
tiktok.com
www.tiktok.com
facebook.com
www.facebook.com
instagram.com
www.instagram.com
twitter.com
www.twitter.com
x.com
telegram.org
t.me
whatsapp.com
"

# 基础 hosts(保留本地回环)
cat > "$TMP" << 'EOF'
127.0.0.1       localhost
::1             ip6-localhost
# KVT DNS 防污染 · DoH(dns.google via VPN)生成 · 自动生成勿手改
EOF

ok=0
for d in $DOMAINS; do
  [ -n "$d" ] || continue
  # DoH 查询 A 记录, 取第一个合法公网 IP(排除保留段)
  ans=$($CURL -s --connect-timeout 4 --max-time 6 -H 'accept: application/dns-json' \
        "$DOH?name=$d&type=A" 2>/dev/null | \
        grep -oE '"data":"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' | head -n1 | \
        sed 's/"data":"//; s/"//')
  # 已知被 GFW 污染的固定假 IP 段(实测): 31.13(FB)/69.171(FB)/157.240(FB)/104.244(Twitter)/
  # 199.59(Twitter)/174.132/185.45.5/203.98/8.7.198/46.82/59.24/78.16/91.108.56
  case "$ans" in
    ""|127.*|10.*|172.16.*|192.168.*|0.*) continue ;;
    31.13.*|69.171.*|69.63.*|157.240.*|104.244.42.*|199.59.*|174.132.*|185.45.5.*) continue ;;
    203.98.*|8.7.198.*|46.82.*|59.24.*|78.16.*|91.108.56.*|243.185.187.*) continue ;;
  esac
  printf '%-28s %s\n' "$ans" "$d" >> "$TMP"
  ok=$((ok+1))
done

if [ "$ok" -gt 0 ]; then
  mv -f "$TMP" "$OUT"
  chmod 644 "$OUT"
  printf 'updated %s domains\n' "$ok"
else
  # 一个都没查到(如VPN未连通) → 保留旧文件, 不覆盖成空的
  rm -f "$TMP"
  printf 'no result, kept old hosts\n'
  [ -f "$OUT" ] || exit 1
fi
