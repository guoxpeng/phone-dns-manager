#!/system/bin/sh
# update-lists.sh -- 更新国内 IPv4 / IPv6 路由表
#
# 数据源(按顺序尝试):
#   1. gaoyifan/china-operator-ip  GitHub 每日更新, BGP + APNIC 汇总, 最全
#   2. ispip.clang.cn              国内可直连, GitHub 打不开时兜底
#
# 用法: sh update-lists.sh          # 更新并写回模块
#       sh update-lists.sh check    # 只显示当前条数
#
# 输出(最后一行 JSON, 给面板读):
#   {"ok":true,"v4":6241,"v6":3447,"src":"gaoyifan"}

M=/data/adb/modules/kernel-vpn-tether
V4=$M/bin/china-v4.txt
V6=$M/bin/cn-v6.txt
T4=$M/bin/.new-v4
T6=$M/bin/.new-v6
CURL=/system/bin/curl

SRC4A="https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"
SRC4B="https://ispip.clang.cn/all_cn.txt"
SRC6A="https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"

count4() { grep -cE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' "$1" 2>/dev/null; }
count6() { grep -cE '^[0-9a-fA-F:]+/[0-9]+$' "$1" 2>/dev/null; }

if [ "$1" = "check" ]; then
  echo "IPv4: $(count4 "$V4") 条  IPv6: $(count6 "$V6") 条"
  exit 0
fi

# 下载会经过隧道(域名不在国内表), 给足超时
fetch() {
  url="$1"; out="$2"
  rm -f "$out"
  $CURL -sL --connect-timeout 8 --max-time 90 \
    --retry 1 --retry-delay 2 "$url" -o "$out" 2>/dev/null
  [ -s "$out" ]
}

src=""
ok4=0
for u in "$SRC4A" "$SRC4B"; do
  if fetch "$u" "$T4"; then
    n=$(count4 "$T4")
    if [ "$n" -ge 3000 ]; then
      ok4=1
      case "$u" in
        *gaoyifan*) src="gaoyifan" ;;
        *clang*)    src="clang.cn" ;;
      esac
      break
    fi
  fi
done

if [ "$ok4" != "1" ]; then
  rm -f "$T4"
  printf '{"ok":false,"error":"下载失败(检查网络或VPN)"}\n'
  exit 1
fi

# 只保留合法 CIDR 行, 去重排序, 去掉明显错误的内网段
grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' "$T4" | \
  grep -vE '^(10\.|127\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[0-2][0-9])\.|198\.(1[89]|2[0-9]|3[01])\.|0\.|22[4-9]\.|2[3-5][0-9]\.)' | \
  sort -u > "$T4.clean"

n4=$(count4 "$T4.clean")
if [ "$n4" -lt 3000 ]; then
  rm -f "$T4" "$T4.clean"
  printf '{"ok":false,"error":"数据异常(%s 条)"}\n' "$n4"
  exit 1
fi
# v7.40.2: 新表比旧表少 20% 以上就当下载被截断/源异常, 保留旧表
#   (原来只卡 3000 条下限: 旧表 6261 条, 新表掉到 3500 条也会直接盖掉)
_old4=$(count4 "$V4")
if [ "${_old4:-0}" -gt 0 ] && [ "$n4" -lt $(( _old4 * 8 / 10 )) ]; then
  rm -f "$T4" "$T4.clean"
  printf '{"ok":false,"error":"新数据偏少(%s < %s 的80%%), 保留旧表"}\n' "$n4" "$_old4"
  exit 1
fi

mv -f "$T4.clean" "$V4"
chmod 644 "$V4"
rm -f "$T4"

# IPv6 拿不到就保留旧的, 不算失败
n6=$(count6 "$V6")
if fetch "$SRC6A" "$T6"; then
  c6=$(count6 "$T6")
  if [ "$c6" -ge 500 ]; then
    # v7.40.2 安全修复: v6 原来一条都不过滤。源被劫持/损坏时, 一条 `::/0` 或 `fc00::/7`
    #   就能写进"国内直连"表 → 本该走 VPN 的流量被直连出去(裸奔)。
    grep -E '^[0-9a-fA-F:]+/[0-9]+$' "$T6" | \
      grep -vE '^(::1?/|fc|fd|fe80|ff|::ffff:|64:ff9b::|2001:db8)' | sort -u > "$T6.clean"
    _new6=$(count6 "$T6.clean")
    if [ "$n6" -gt 0 ] && [ "$_new6" -lt $(( n6 * 8 / 10 )) ]; then
      # 新 v6 比旧表少 20% 以上 → 当异常, 保留旧表
      rm -f "$T6.clean"
    else
      mv -f "$T6.clean" "$V6"
      chmod 644 "$V6"
      n6=$(count6 "$V6")
    fi
  fi
  rm -f "$T6" "$T6.clean"
fi

printf '{"ok":true,"v4":%s,"v6":%s,"src":"%s"}\n' "$n4" "$n6" "$src"
