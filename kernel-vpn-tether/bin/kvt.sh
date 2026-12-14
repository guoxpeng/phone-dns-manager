#!/system/bin/sh
#==============================================================
# kvt.sh -- Kernel VPN Tether (三内核兼容的热点 VPN 桥)
#
# 只做一件事: 把热点 / USB / 蓝牙共享进来的流量, 送进当前正在运行的
# 内核 VPN 隧道(netproxy / xraytun0 / tailscale0), 并在出口做 SNAT。
# 本机 App 的流量完全交给各个 VPN 模块自己的规则, 本脚本不碰。
#
# 用法: sh kvt.sh {on|off|status|watch}
#==============================================================

LOG=/data/adb/kvt.log
# v5.5: iproute2 绝对路径 —— 面板/手动调用 kvt.sh 时 PATH 里 busybox ip 在前,
# busybox ip 不支持 uidrange/编号table, 会让应用直连"加规则失败"。守护里写死避免环境差异。
IP=/system/bin/ip
CONF=/data/adb/kvt.conf
STATE=/data/adb/kvt.state
FB_CACHE=/data/adb/kvt-fallback.cache
DNS_UP_FILE=/data/adb/kvt.dnsup     # 记住当前真正在用的 DNS 上游(面板/状态要用)
MODDIR=/data/adb/modules/kernel-vpn-tether
CNLIST="$MODDIR/bin/china-v4.txt"   # gaoyifan/china-operator-ip, BGP+CI 每日更新
CNLIST6="$MODDIR/bin/cn-v6.txt"     # 同项目 IPv6 表
CNLIST_EXTRA="$MODDIR/bin/cn-extra.txt"   # v7.8 用户自定义补充段(不被每日更新覆盖)

#---------------- 默认配置(/data/adb/kvt.conf 可覆盖) ----------------
VPN_IF=""                 # 手工指定隧道接口, 留空=自动按 CORES 优先级
CORES="tailscale0 netproxy xraytun0"   # 三内核优先级(用户平时用Tailscale,放首位;每次只开一个)
VPN_MODE=auto             # 内核VPN模式(v3.1): auto=自动识别当前运行的VPN
                          # netproxy / xraytun0 / tailscale0=只用指定内核
                          # off=关闭VPN接管, 手机走当前原生网口(WiFi/蜂窝)
NATIVE_RULE_PREF=10040    # off模式: 强制本机走原生网口的ip rule优先级(高于tailscale的10000/低于其13001需谨慎)
TABLE=1600                # 热点流量策略路由表
CN_TABLE=1601             # 国内直连路由表(CN_DIRECT=1 时启用)
PREF=8050                 # fwmark -> VPN 表规则优先级
CN_PREF=7900              # fwmark -> 国内直连表优先级(必须小于 PREF)
SUBNET_PREF=8105          # 热点网段源地址规则
MARK=0x4b56
DISABLE_OFFLOAD=1
KILL_BPF=1
MASQ=1
MSS_CLAMP=1
BLOCK_TETHER_V6=1
V6_TETHER_OFF=0
STRICT=0                  # 1=热点在但 VPN 不在就阻断; 0=跟随开热点时的意图
CN_DIRECT=0               # 1=给全隧道内核(如 Tailscale)加国内网段直连
MODE=smart                # global=全部走VPN  smart=先直连、连不上自动改走VPN  off=普通热点不接管
SHARE=1                   # 1=把 VPN 共享给热点/其它设备; 0=只做本机分流, 热点走普通网络
USB_TETHER=0              # 1=接管 USB 网络共享口(rndis/ncm/usbX), 给电脑做 VPN 转发;
                          # 0=不接管(默认)。不接管时插拔数据线对本机分流零影响,
                          #   也不会因为共享口出现/消失而触发规则重建。
                          # 注意: SHARE 与 MODE 独立! 关共享不会影响本机无感分流
TABLE_FB=1602             # 智能模式: "连不上"目标 IP 的动态 VPN 路由表
                          # ★ v7.27 铁律: 本表【只放 /32 精确回退项, 严禁 default】
                          #   指向本表的 rule(pref 7980)优先级高于直连规则(10050/10500),
                          #   一旦表里有 default dev $VPN, 全部带 mark 0x4b56 的流量
                          #   都会被截进隧道 -> 国内 App 走海外出口 -> 风控/断线。
FB_PREF=7980              # 智能模式回退规则优先级(高于主表)
                          #   保持 7980 不动: 热点客户端流量同样打 mark 0x4b56,
                          #   改大到 10550 会把热点智能回退也挪到直连规则之后 -> 破坏热点分流。
GLOBAL_TABLE=1607         # 全局路由表: MODE=global 时本机流量走VPN(内含LAN throw)
GLOBAL_PREF=9900          # 全局路由规则优先级(高于10001/10050/10500/11000, 低于local)
LOCAL_CN=1                # 1=本机也分流: 国内网站直连(绕过VPN出口),国外才走VPN
LOCAL_CN_TABLE=1603       # 本机国内直连专用表(与热点的1601分开)
LOCAL_CN_PREF=10500       # 本机国内直连规则优先级(必须小于VPN的13001; 避开 netd 的 10000/11000/12000)
                          # 关键教训: shellscaled/Tailscale 的 MagicDNS(exit-doh) 自己会管 DNS,
                          # 且通过出口节点做 DoH(WiFi/蜂窝都通)。模块若强行设 dns.google 私人DNS,
                          # 蜂窝下 853 端口不通 → "无法连接私人DNS" → 所有域名解析失败(全网断)。
                          # 只有确认内核VPN没有DNS能力时才设 1 兜底。
DNS_PROVIDER=dns.google   # dot 模式的 DoT 服务器(经隧道 853)
DNS_PROVIDER_NATIVE=dns.alidns.com  # v3.6: 无VPN/纯SIM卡时用的 DoT(国内853可达,解析干净,保护X/FB账号)
DNS_ALT=""                # 备用 DoT。实测 one.one.one.one 在本环境不可用(主机名自己就解析不了),
                          # 切过去反而把污染结果灌进缓存。留空=只用 dns.google。
# FIX(2026-11-27): 默认改为 off —— 让内核 VPN 自带的 DNS 接管(Tailscale MagicDNS
# 经 exit node DoH, 解析干净且不明文泄露)。旧默认 dnat 把所有 53 改送 8.8.8.8,
# 但 Tailscale exit node 会拦截 8.8.8.8:53 返回错误 → 外网域名解析失败/被污染,
# 且 dnat 抢在 MagicDNS 的 REDIRECT 链前面, 把本来干净的通道压制掉了。
# 实测: 撤掉 dnat 后 YouTube/Google 均解析到真实 IP、curl 200(DNS 0.19s)。
DNS_MODE=off              # off  = 不动53, 交给内核VPN自带DNS(MagicDNS/核心DNS), 推荐
                          # dnat = 把53改送 DNS_UPSTREAM(仅当内核VPN没有DNS能力时用,
                          #        与 Tailscale exit node 冲突, 别和它一起开)
                          # dot  = 私人DNS(DoT, 隧道抖动会弹"无法访问私人DNS")
DNS_UPSTREAM=8.8.8.8      # dnat 模式的目标DNS。它不在国内直连表里 → 自动走VPN出口, 解析不被污染
DNS_UPSTREAM6=2001:4860:4860::8888
DNS_UPSTREAM_ALT="1.1.1.1 9.9.9.9"
                          # 主上游不通时依次尝试。国外酒店/机场网络常封 8.8.8.8,
                          # 死守一个上游 = 全设备断网, 所以必须留后备。
REGION_AUTO=1             # 1=按 SIM 国家码自动适配: 检测到在国外就关掉"国内直连",
                          #   让全部流量走 VPN(当地运营商访问国内 IP 常常绕远/不通,
                          #   而且国外网络下国内 IP 表毫无意义)。回国会自动恢复。
DNS_FIX=1                 # 1=启用 DoH+hosts 防污染(国外域名拿真实IP,绕开被污染的DNS)
DNS_STRICT=1              # 1=启用私人DNS(DoT); 0=只用hosts兜底, 不动系统设置
HOSTS_MOUNTED=0           # 运行时状态: hosts是否已挂载
DNS_BAD_TICKS=0           # 运行时: 连续解析失败计数(用于自动回滚)
V6_UPLINK=""              # 国内IPv6走哪个物理口; 留空=自动选有真实IPv6的蜂窝口(不走VPS,保持IP干净)
                          # 用户场景: 家里软路由无IPv6, 手机蜂窝有240e:地址 → 国内v6走蜂窝, 国外走VPS IPv4
FB_MAX=200                # 动态回退 IP 上限
NP_WANT=1                 # 面板 NetProxy 开关的意图(1=用户要它跑着)。只用来决定"一键修复"要不要拉起它
                          # 注意: 不在守护里强制停止 NetProxy —— 它自己的 service.sh 会开机自启,
                          # 我们的守护去关它就会变成两边对打(实测过这种循环很致命)
FO_ENABLE=1               # fail-open: VPN/依赖(tailscaled/magicdns/Vector)崩溃时自动放行 DNS
                          # 走系统解析, 保证 WiFi/蜂窝原生网络照常可用(信号满格却上不了网的防护)
                          # 保证 X/Facebook/Telegram 等账号在任何网络都不被国内DNS污染/风控
INTERVAL=1                 # v4.1: 1秒轮询, 切网更快发现(原2秒)。重建已优化为零空窗, 1秒无忧。
#--------------------------------------------------------------------

[ -f "$CONF" ] && . "$CONF"

# 运行时状态(不写进 conf, 每轮热重载不会被覆盖)
DNS_UP_ACTIVE="${DNS_UP_ACTIVE:-$(cat "$DNS_UP_FILE" 2>/dev/null)}"
[ -n "$DNS_UP_ACTIVE" ] || DNS_UP_ACTIVE="$DNS_UPSTREAM"   # 当前真正在用的 dnat 上游
REGION=""                                          # cn / 其它国家码 / unknown
REGION_HITS=0                                       # 同一判定连续命中次数(防双卡抖动)
REGION_APPLIED=""                                   # 已经生效的区域策略

# 面板状态缓存: 守护每 2 秒本来就在算这些, 顺手写文件; 面板只 read 文件。
# 之前面板每次打开都现场跑 settings/getprop/iptables/ping, 实测 1.5~2.2 秒。
STATUS_CACHE=/data/adb/kvt.stat
YTF=/data/adb/kvt.ytip
STAT_CN4=""; STAT_CN6=""; STAT_RULES=""; STAT_CNRULE=""; STAT_CHAINS=""; STAT_DNSMODE=""
NP_CFG=/data/adb/modules/netproxy/config/singbox/config.json
NP_CTL=/data/adb/modules/netproxy/bin/netproxyctl
NP_SVC=/dev/netproxy/service.json

CHAIN_MARK=KVT_MARK
CHAIN_FWD=KVT_FWD
CHAIN_FWD6=KVT_FWD6
CHAIN_NAT=KVT_NAT
CHAIN_BLOCK=KVT_BLOCK
CHAIN_RA6=KVT_RA6

vt_log() {
  if [ -f "$LOG" ]; then
    sz=$(wc -c < "$LOG" 2>/dev/null)
    [ -n "$sz" ] && [ "$sz" -gt 262144 ] && tail -n 200 "$LOG" > "$LOG.tmp" 2>/dev/null && mv -f "$LOG.tmp" "$LOG"
  fi
  { printf '%s %s\n' "$(date '+%m-%d %H:%M:%S')" "$*"; } 2>/dev/null >> "$LOG"
  command log -t KVT "$*" 2>/dev/null
  return 0
}

list_ifaces() {
  ip -o link show 2>/dev/null | cut -d: -f2 | cut -d@ -f1 | tr -d ' '
}

has_ipv4() {
  ip -4 -o addr show dev "$1" 2>/dev/null | grep -q 'inet '
}

has_global_v6() {
  ip -6 -o addr show dev "$1" scope global 2>/dev/null | grep 'inet6 ' | grep -qEv 'inet6 f[cd]|inet6 fe80'
}

subnet_of() {
  ip -4 route show table main dev "$1" scope link 2>/dev/null | cut -d' ' -f1 | grep '/' | head -n1
}

tethered_ifaces() {
  dumpsys tethering 2>/dev/null | sed -n 's/^ *\([A-Za-z0-9_.-]*\) - TetheredState.*/\1/p'
}

tether_upstream() {
  dumpsys tethering 2>/dev/null | sed -n 's/.*Current upstream interface(s): \[\([^]]*\)\].*/\1/p' | tr ',' ' '
}

ap_iface() {
  dumpsys wifi 2>/dev/null | sed -n 's/.*mApInterfaceName: *\([A-Za-z0-9_.-]*\).*/\1/p' | head -n1
}

_current_uplink_raw() {
  # 2026-12-11 用户要求"有WiFi走WiFi": WiFi有IP且真能上网 → 优先WiFi(10秒缓存,避免每秒ping耗电)
  _wp_now=$(date +%s 2>/dev/null)
  _wp_c=$(cat /data/adb/kvt-wifi-pref.cache 2>/dev/null)
  _wp_ct=$(printf '%s' "$_wp_c" | awk '{print $1}')
  _wp_cv=$(printf '%s' "$_wp_c" | awk '{print $2}')
  if [ "$_wp_cv" = "wlan0" ] && [ -n "$_wp_ct" ] && [ $(( _wp_now - _wp_ct )) -lt 10 ] && \
     ip -4 addr show dev wlan0 2>/dev/null | grep -q 'inet '; then
    printf '%s\n' "wlan0"; return 0
  fi
  if [ "$_wp_cv" != "wlan0" ] || [ -z "$_wp_ct" ] || [ $(( _wp_now - _wp_ct )) -ge 10 ]; then
    if ip -4 addr show dev wlan0 2>/dev/null | grep -q 'inet '; then
      _wp_gw=$(ip -4 route show table wlan0 2>/dev/null | sed -n 's/^default via \([0-9][0-9.]*\).*/\1/p' | head -n1)
      [ -n "$_wp_gw" ] || _wp_gw=$(ip -4 route show table all 2>/dev/null | sed -n 's/^default via \([0-9][0-9.]*\) dev wlan0 .*/\1/p' | head -n1)
      if [ -n "$_wp_gw" ] && ping -I wlan0 -c1 -W1 223.5.5.5 >/dev/null 2>&1; then
        printf '%s wlan0\n' "$_wp_now" > /data/adb/kvt-wifi-pref.cache 2>/dev/null
        printf '%s\n' "wlan0"; return 0
      fi
    fi
    printf '%s none\n' "$_wp_now" > /data/adb/kvt-wifi-pref.cache 2>/dev/null
  fi
  # v7.5 合并版: dumpsys活跃网络(准确反映用户当前用的网络) + ARP邻居可达性验证(修复假连接WiFi)。
  # 背景: 纯dumpsys方案在"WiFi假连接"(有IP+有默认路由但网关不通)时会误选该口,
  #   国内直连表指向死网关 → 国内App全部 Connection reset(实测踩到);
  #   而纯内核选路(ip route get)在VPN全局接管时命中tun口, 分不清物理出口。
  # 合并: dumpsys拿活跃网络 → 用 ip neigh 的ARP状态秒验网关是否真的活着 → 不可用则回退。
  # 注意: 不用 ping(死网关要1秒超时, 拖慢1秒轮询的主循环); ARP查询是本地内核, 零延迟零耗电。
  _phys_ok() {
    case "$1" in
      lo|dummy*|ifb*|tunl0|ip6tnl0|sit0|gre*|erspan*|ip_vti*|ip6_vti*|tcmd*|p2p*|wifi-aware*|netproxy|xraytun*|tailscale*|clash*|mihomo*|sing*|wg*|tun*|utun*|vpn*|zt*|warp*) return 1 ;;
      wlan*|rmnet*|r_rmnet*|ccmni*|eth*|ncm*|rndis*|usb*|ap*|swlan*|softap*|bt-pan) return 0 ;;
      *) return 1 ;;
    esac
  }
  _has_gw() { ip -4 route show table all 2>/dev/null | grep -q "default .*dev $1 "; }
  # 网关是否真的活着: 查ARP邻居状态(REACHABLE/STALE/DELAY=活, FAILED/INCOMPLETE=假连接)
  _gw_alive() {
    [ -n "$1" ] || return 1
    _ga_gw=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $1 .*/\1/p" | head -n1)
    [ -n "$_ga_gw" ] || return 1
    # 蜂窝网关是同网段的运营商侧地址, ARP不一定有 → 用路由可达性兜底
    case "$1" in
      rmnet*|r_rmnet*|ccmni*)
        ip route get "$_ga_gw" 2>/dev/null | grep -q "dev $1" && return 0
        return 1 ;;
    esac
    _ga_st=$(ip neigh show "$_ga_gw" 2>/dev/null | awk '{print $NF}' | head -n1)
    case "$_ga_st" in
      FAILED|INCOMPLETE|NOARP|INVALID) return 1 ;;
    esac
    # 没有ARP记录(可能刚连上还没解析): 保守认为可达, 不因ARP缺失而误杀正常网络
    [ -z "$_ga_st" ] && return 0
    return 1
  }
  # ① Android 活跃默认网络的接口(最准, 且不受VPN策略路由影响)
  _def=$(dumpsys connectivity 2>/dev/null | sed -n 's/.*Active default network: *\([0-9]*\).*/\1/p' | head -n1)
  if [ -n "$_def" ]; then
    _dif=$(dumpsys connectivity 2>/dev/null | grep -m1 "network{$_def}" | sed -n 's/.*InterfaceName: *\([A-Za-z0-9_.-]*\).*/\1/p' | head -n1)
    if _phys_ok "$_dif" && has_ipv4 "$_dif" && _has_gw "$_dif" && _gw_alive "$_dif"; then
      printf '%s\n' "$_dif"; return 0
    fi
    # 活跃口是假连接 → 继续往下找真正能用的物理口
  fi
  # ② 内核选路(命中物理口时最准; 命中tun口则跳过)
  _eg=$(ip route get 8.8.8.8 2>/dev/null | head -n1 | sed -n 's/.*dev \([^ ]*\).*/\1/p')
  if _phys_ok "$_eg" && has_ipv4 "$_eg" && _has_gw "$_eg" && _gw_alive "$_eg"; then printf '%s\n' "$_eg"; return 0; fi
  # ③ tethering upstream(热点场景)
  _u=$(tether_upstream 2>/dev/null | head -n1)
  if _phys_ok "$_u" && has_ipv4 "$_u" && _has_gw "$_u" && _gw_alive "$_u"; then printf '%s\n' "$_u"; return 0; fi
  # ④ 兜底: 物理默认路由, 优先网关真活着的, 再非wlan, 再wlan
  _devs=$(ip -4 route show table all 2>/dev/null | sed -n 's/^default .*dev \([^ ]*\).*/\1/p' | sort -u)
  for d in $_devs; do if _phys_ok "$d" && has_ipv4 "$d" && _gw_alive "$d"; then printf '%s\n' "$d"; return 0; fi; done
  for d in $_devs; do if _phys_ok "$d" && has_ipv4 "$d"; then case "$d" in wlan*) ;; *) printf '%s\n' "$d"; return 0 ;; esac; fi; done
  for d in $_devs; do if _phys_ok "$d" && has_ipv4 "$d"; then printf '%s\n' "$d"; return 0; fi; done
  return 1
}

# v7.40: 一轮只采一次样。所有 $(current_uplink) 调用共享同一结果。
#   原来每轮调 3~5 次, 每次都跑 2 次 dumpsys + 1~2 次 table all(50~120 ms)。
UPLINK_CACHE=""
current_uplink() {
  [ -n "${UPLINK_CACHE:-}" ] && { printf '%s\n' "$UPLINK_CACHE"; return 0; }
  _current_uplink_raw
}
refill_uplink() {
  UPLINK_CACHE=$(_current_uplink_raw 2>/dev/null)
  return 0
}

default_route_devs() {
  ip route show table all 2>/dev/null | sed -n 's/^default .*dev \([^ ]*\).*/\1/p' | sort -u
}

np_backend() {
  f=/data/adb/modules/netproxy/config/inbound/inbound.json
  [ -f "$f" ] || { printf '%s\n' none; return 0; }
  if grep -q '"backend"[[:space:]]*:[[:space:]]*"tun"' "$f" 2>/dev/null; then
    printf '%s\n' tun
  else
    printf '%s\n' ebpf
  fi
}

# 选择当前可用的内核隧道接口: $VPN / $CORE
detect_vpn() {
  VPN=""
  CORE=""
  NP_BACKEND=$(np_backend)

  # ---- v3.1 内核VPN模式 ----
  # off: 用户明确关闭VPN, 不接管任何隧道(守护据此走原生网口)
  [ "${VPN_MODE:-auto}" = "off" ] && return 1
  # 手动指定某个内核: 只认这个接口, 不用自动识别(即使别的VPN在跑也不接管)
  case "${VPN_MODE:-auto}" in
    auto|"") ;;
    *)
      _want="$VPN_MODE"
      # 允许面板传应用名, 归一化到接口名
      case "$_want" in
        magic_v2ray|v2ray|xray) _want=xraytun0 ;;
        tailscale|ts)           _want=tailscale0 ;;
        netproxy|np)            _want=netproxy ;;
      esac
      if ip link show "$_want" >/dev/null 2>&1 && has_ipv4 "$_want"; then
        VPN="$_want"
        case "$_want" in
          netproxy)    CORE="NetProxy" ;;
          xraytun0)    CORE="Magic V2Ray" ;;
          tailscale0)  CORE="Tailscale" ;;
          *)           CORE="$_want" ;;
        esac
        return 0
      fi
      # 指定的内核此刻不在(没启动/崩了): 返回失败 → 原生网络, 不偷偷切到别的VPN
      return 1
      ;;
  esac

  if [ -n "$VPN_IF" ]; then
    for n in $VPN_IF; do
      if ip link show "$n" >/dev/null 2>&1 && has_ipv4 "$n"; then
        VPN="$n"; CORE="manual"; return 0
      fi
    done
  fi

  # 1) 先看"实际出口": 同时开着两个 VPN(比如 NetProxy + Tailscale)时,
  #    谁真正接管了默认路由就用谁 —— 否则面板显示的内核和实际走的不是同一个,
  #    热点共享也会被送进一个没在用的隧道。
  _eg=$(ip route get 8.8.8.8 2>/dev/null | sed -n 's/.*dev \([^ ]*\).*/\1/p' | head -n1)
  case "$_eg" in
    netproxy|xraytun*|tailscale*|clash*|mihomo*|meta*|sing*|wg*|tun*|utun*|vpn*|zt*|ppp*|l2tp*|warp*|ssl*)
      if has_ipv4 "$_eg"; then
        VPN="$_eg"
        case "$_eg" in
          netproxy)            CORE="NetProxy" ;;
          xraytun*)            CORE="Magic V2Ray" ;;
          tailscale*)          CORE="Tailscale" ;;
          clash*|mihomo*|meta*) CORE="Clash/Mihomo" ;;
          sing*)               CORE="sing-box" ;;
          wg*)                 CORE="WireGuard" ;;
          *)                   CORE="$_eg" ;;
        esac
        return 0
      fi
      ;;
  esac

  # 2) 按 CORES 里写的接口名依次找(不管它属于哪个 VPN 应用, 有 IPv4 就算就绪)
  #    配置里 CORES 被清空时用内置顺序: NetProxy 排第一 —— 它是全功能代理(带国内外规则),
  #    Tailscale 是组网用的, 两个同时开时应该优先用 NetProxy 出口。
  for c in ${CORES:-netproxy xraytun0 tailscale0}; do
    if ip link show "$c" >/dev/null 2>&1 && has_ipv4 "$c"; then
      VPN="$c"
      case "$c" in
        netproxy) CORE="NetProxy" ;;
        xraytun*) CORE="Magic V2Ray" ;;
        tailscale*) CORE="Tailscale" ;;
        clash*|mihomo*|meta*) CORE="Clash/Mihomo" ;;
        sing*) CORE="sing-box" ;;
        wg*) CORE="WireGuard" ;;
        *) CORE="$c" ;;
      esac
      return 0
    fi
  done

  # 3) 通用发现: 任何"有 IPv4 + 在策略表里持有 default 路由"的虚拟隧道
  #    兼容 Clash / Mihomo / sing-box / Xray / WireGuard / OpenVPN / IPSec /
  #    Tailscale / zerotier / 未知内核 VPN —— 不依赖具体应用名
  RD=$(default_route_devs)
  for n in $(list_ifaces); do
    case "$n" in
      lo|dummy*|ifb*|rmnet*|r_rmnet*|ccmni*|p2p*|wifi-aware*|tcmd*|ncm*|rndis*|usb*|wlan*|ap*|swlan*|softap*|bt-pan|eth*|tunl0|ip6tnl0|sit0|gre0|gretap0|erspan0|ip_vti0|ip6_vti0) continue ;;
    esac
    has_ipv4 "$n" || continue
    if echo "$RD" | grep -qx "$n"; then
      VPN="$n"; CORE="$n"; return 0
    fi
  done

  # 4) 兜底: 名字像隧道但路由还没建好的(刚启动瞬间)
  for n in $(list_ifaces); do
    case "$n" in
      lo|dummy*|ifb*|rmnet*|r_rmnet*|ccmni*|p2p*|wifi-aware*|tcmd*|ncm*|rndis*|usb*|wlan*|ap*|swlan*|softap*|bt-pan|eth*) continue ;;
    esac
    case "$n" in
      tun*|wg*|utun*|vpn*|clash*|sing*|mihomo*|xray*|tailscale*|zt*|ipsec*|ppp*|l2tp*|warp*|ssl*) 
        has_ipv4 "$n" && { VPN="$n"; CORE="$n"; return 0; } ;;
    esac
  done
  return 1
}

detect_tethers() {
  TETHERS=""
  UPLINK=$(current_uplink)
  # ap_iface 要读 dumpsys wifi(3 秒), 不放在这里; 只有 tethered 列表为空时才去问

  if [ -n "$TETHER_IF" ]; then
    for n in $TETHER_IF; do
      ip link show "$n" >/dev/null 2>&1 && TETHERS="$TETHERS $n"
    done
    TETHERS=$(echo $TETHERS)
    [ -n "$TETHERS" ]
    return
  fi

  for n in $(tethered_ifaces); do
    [ "$n" = "lo" ] && continue
    [ -n "$VPN" ] && [ "$n" = "$VPN" ] && continue
    # v7.30 USB共享开关: USB_TETHER=0 时不接管 USB 网络共享口。
    #   原因(用户 2026-12-11 反馈"拔数据线就暂停"): 这些口是插数据线时出现/消失的,
    #   会让 TETHERS 反复变化 -> 状态判定变化 -> 触发全量拆链重建 -> 本机分流短暂失效。
    #   USB_TETHER=1 时才纳入(给电脑做 VPN 转发, 与热点共享同一套逻辑)。
    if [ "${USB_TETHER:-0}" != "1" ]; then
      case "$n" in
        rndis*|ncm*|usb[0-9]*|usbnet*) continue ;;
      esac
    fi
    if [ "$n" = "$UPLINK" ] && [ "$ALLOW_SAME_IF" != "1" ]; then
      vt_log "跳过共享接口 $n: 它同时是当前上游(如需同口共享请设 ALLOW_SAME_IF=1)"
      continue
    fi
    ip link show "$n" >/dev/null 2>&1 || continue
    has_ipv4 "$n" || continue
    TETHERS="$TETHERS $n"
  done
  TETHERS=$(echo $TETHERS)
  [ -n "$TETHERS" ] && return 0

  # 走到这里说明没抓到共享口, 才付 dumpsys wifi 的代价再确认一次
  AP=$(ap_iface)
  if [ -n "$AP" ] && [ "$AP" != "null" ] && [ "$AP" != "$UPLINK" ] && ip link show "$AP" >/dev/null 2>&1 && has_ipv4 "$AP"; then
    TETHERS="$AP"
  fi
  for n in $(list_ifaces); do
    case "$n" in
      rmnet*|r_rmnet*|ccmni*|dummy*|ifb*|sit*|ip6tnl*|gre*|p2p*|wifi-aware*|tcmd*) continue ;;
    esac
    case "$n" in
      wlan[1-9]*|ap[0-9]*|swlan*|softap*|rndis*|ncm*|usb[0-9]*|bt-pan) : ;;
      *) continue ;;
    esac
    # v7.30 USB共享开关: 同补丁2, USB_TETHER=0 时不接管 USB 类共享口。
    if [ "${USB_TETHER:-0}" != "1" ]; then
      case "$n" in
        rndis*|ncm*|usb[0-9]*|bt-pan) continue ;;
      esac
    fi
    [ -n "$VPN" ] && [ "$n" = "$VPN" ] && continue
    [ "$n" = "$UPLINK" ] && [ "$ALLOW_SAME_IF" != "1" ] && continue
    has_ipv4 "$n" || continue
    case " $TETHERS " in *" $n "*) continue ;; esac
    TETHERS="$TETHERS $n"
  done
  TETHERS=$(echo $TETHERS)
  [ -n "$TETHERS" ]
}

# 国内网段直连表: 只给打了 KVT mark 的热点流量用; 未命中的继续 fallthrough 到 VPN 表
apply_cn_table() {
  [ "$CN_DIRECT" = "1" ] || return 0
  [ -f "$CNLIST" ] || { vt_log "CN_DIRECT=1 但缺少 $CNLIST, 跳过国内直连"; return 1; }
  U=$(current_uplink | head -n1)
  [ -n "$U" ] || return 1
  GW=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $U .*/\1/p" | head -n1)
  ip route flush table "$CN_TABLE" 2>/dev/null
  n=0
  # v7.8: 合并 CNLIST(每日自动更新) + CNLIST_EXTRA(用户自定义补充, 不会被覆盖)
  #       补充表用于"国内域名但CDN在列表外"的段(如字节系 182.242.x) 以及
  #       必须直连的固定IP(如AI模型服务器) —— 否则这些流量会被判成国外走VPN。
  { cat "$CNLIST" 2>/dev/null; cat "$CNLIST_EXTRA" 2>/dev/null; } | \
  while read -r cidr; do
    case "$cidr" in ""|"#"*) continue ;; esac
    if [ -n "$GW" ]; then
      ip route add "$cidr" via "$GW" dev "$U" table "$CN_TABLE" 2>/dev/null && n=$((n+1))
    else
      ip route add "$cidr" dev "$U" table "$CN_TABLE" 2>/dev/null && n=$((n+1))
    fi
  done
  ip rule show 2>/dev/null | grep -q "fwmark $MARK lookup $CN_TABLE" || \
    ip rule add fwmark "$MARK" lookup "$CN_TABLE" pref "$CN_PREF" 2>/dev/null
  [ "$n" -gt 0 ] && vt_log "国内直连表已建: $n 条 CIDR, 上游=$U"
  [ "$n" -gt 0 ]
}

cleanup_cn_table() {
  for p in $(ip rule show 2>/dev/null | grep "lookup $CN_TABLE" | cut -d: -f1); do
    ip rule del pref "$p" 2>/dev/null
  done
  ip route flush table "$CN_TABLE" 2>/dev/null
}

# ---- 智能模式: 直连探测 + 失败目标自动改走 VPN ----
# 原理(借鉴 Clash fallback / vproxy 健康探测):
#   1) 新连接默认走国内直连(表 $TABLE 的默认路由是物理出口)
#   2) 扫描 conntrack, 找"来自热点网段 + SYN_SENT 卡住"的目标 IP
#   3) 把该 IP 以 /32 写进表 $TABLE_FB(默认路由指向 VPN), 后续连接自动走 VPN
#   4) 带缓存与上限, 避免反复探测/无限膨胀
is_private_ip() {
  case "$1" in
    10.*|172.16.*|172.17.*|172.18.*|172.19.*|172.2*|172.3*|192.168.*|100.64.*|127.*|169.254.*|0.*) return 0 ;;
  esac
  return 1
}

smart_probe() {
  [ "$MODE" = "smart" ] || return 0
  [ -n "$VPN" ] || return 0
  [ -r /proc/net/nf_conntrack ] || return 0
  [ -f "$FB_CACHE" ] || : > "$FB_CACHE" 2>/dev/null

  # 热点网段(用于只看热点客户端的连接, 不看本机 App)
  _nets=""
  for t in $TETHERS; do
    sn=$(subnet_of "$t")
    [ -n "$sn" ] && _nets="$_nets ${sn%.*}"
  done
  [ -n "$_nets" ] || return 0

  # 先清理过期的回退项(TTL 1 小时)
  _now=$(date +%s 2>/dev/null)
  if [ -n "$_now" ] && [ -s "$FB_CACHE" ]; then
    # v7.32: smart_probe 的过期清理逻辑本来是对的(用 _expired 取过期项),
    #   但它和 local_probe 共用同一个 FB_CACHE 文件 → 两个函数的清理会互相打架。
    #   统一成 local_probe 的写法: 遍历原始缓存, 只删已过期项的路由。
    while read -r _eip _ets; do
      [ -n "$_eip" ] || continue
      [ -n "$_ets" ] || continue
      _exp=$(( _ets + 600 ))
      [ "$_exp" -le "$_now" ] && ip route del "$_eip/32" table "$TABLE_FB" 2>/dev/null
    done < "$FB_CACHE"
    awk -v now="$_now" '$2 + 600 > now' "$FB_CACHE" > "$FB_CACHE.tmp" 2>/dev/null
    mv -f "$FB_CACHE.tmp" "$FB_CACHE" 2>/dev/null
  fi

  _cnt=$(wc -l < "$FB_CACHE" 2>/dev/null)
  [ -n "$_cnt" ] || _cnt=0

  # conntrack 行格式: ipv4 2 tcp 6 <倒计时> SYN_SENT src=<ip> dst=<ip> ...
  # 倒计时小于 100(初始约120) = SYN 发出 20 秒以上没回应 = 疑似不通
  awk 'BEGIN{FS=" "} /^ipv4/ && /tcp/ && /SYN_SENT/ {
    s=$7; d=$8; sub(/^src=/,"",s); sub(/^dst=/,"",d); print $5, s, d
  }' /proc/net/nf_conntrack 2>/dev/null | \
  while read -r _tmo _src _dst; do
    [ "$_cnt" -ge "$FB_MAX" ] && break
    case "$_tmo" in ''|*[!0-9]*) continue ;; esac
    [ "$_tmo" -ge 100 ] && continue
    _ok=0
    for pre in $_nets; do case "$_src" in "$pre".*) _ok=1;; esac; done
    [ "$_ok" = "1" ] || continue
    is_private_ip "$_dst" && continue
    grep -q "^$_dst " "$FB_CACHE" 2>/dev/null && continue
    ip route replace "$_dst/32" dev "$VPN" table "$TABLE_FB" 2>/dev/null || continue
    printf '%s %s\n' "$_dst" "$(date +%s 2>/dev/null)" >> "$FB_CACHE" 2>/dev/null
    _cnt=$((_cnt+1))
    vt_log "智能分流: $_dst 直连超时, 改走 $VPN"
  done
}

cleanup_fallback() {
  ip route flush table "$TABLE_FB" 2>/dev/null
  : > "$FB_CACHE" 2>/dev/null
}

# ---- 本机也分流: 国内网段直连, 绕过 Tailscale/内核VPN 的全局出口 ----
# 背景: 内核VPN(如Tailscale exit node)用 ip rule 13001 把所有本机流量送进 VPN 表;
#       国内站(如 tianxi.cn 腾讯云北京)绕道美国, 延迟从 65ms 变 417ms。
# 做法: 用更高优先级(12000)的规则 "to <国内网段> lookup <物理出口表>", 先于 13001 命中。
apply_local_cn() {
  [ "$LOCAL_CN" = "1" ] || return 0
  U=$(current_uplink | head -n1)
  [ -n "$U" ] || return 1
  # 必须限定 IPv4 网关: ip route show table all 里 IPv6 默认路由也写成
  # "default via fe80::xxxx dev wlan0", 旧正则会抓到 link-local 地址当 v4 网关,
  # 导致 6000 条 route add 全部失败、表被清空 → 切网后国内全断。
  _gw=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $U .*/\1/p" | head -n1)
  _have=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
  _have6=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
  _dev=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | sed -n 's/.*dev \([^ ]*\).*/\1/p' | head -n1)
  _oldgw=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -m1 '/' | sed -n 's/.*via \([0-9][0-9.]*\).*/\1/p')
  # 表已完整、出口和网关都没变、规则在位 → 直接复用(重建 6000+ 条要一分钟)
  # WiFi 重连出口名还是 wlan0 但网关可能变, 所以必须连网关一起比对。
  # IPv6 也要查: 蜂窝口刚切过来时 v6 可能建失败, 之后 v4 满但 v6 空 → 国内 IPv6 全走 VPN。
  # 但运营商此刻没下发 v6 时别重建(否则每轮白跑 6000 条 v4)。
  _anyv6=0
  for _vif in $(list_ifaces); do
    case "$_vif" in rmnet*|r_rmnet*|ccmni*|wlan*)
      ip -6 -o addr show dev "$_vif" scope global 2>/dev/null | grep -qE 'inet6 (2|3|2001|240e|2408|2409)' && _anyv6=1 && break ;;
    esac
  done
  # v7.3 修复: 旧条件要求 have6<100 且 anyv6=0, 但设备有蜂窝IPv6时表必然建满3493条,
  # 条件永远不满足 → 每次调用都重建9700条(耗电元凶之一)。
  # 新条件: v4表满 + 出口/网关一致 + 规则在 即可复用;
  # IPv6 表的完整性交给自愈分支(有v6地址但v6表<100时单独重建), 不在这里重复要求。
  # v7.8: 补充表(CNLIST_EXTRA)里的段必须也在表里 —— 补充表变了(用户加/删)也要重建,
  #       否则新增的直连段永远不生效(如AI服务器IP、字节系CDN段)。
  #       否则新增的直连段永远不生效(如AI服务器IP、字节系CDN段)。
  # v7.10: 检查补充表的【全部】段(旧版只查第一条 → 后面新增的段漏检 → 永远不重建)
  _extra_miss=0
  if [ -s "$CNLIST_EXTRA" ]; then
    _exall=$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' "$CNLIST_EXTRA" 2>/dev/null)
    [ -n "$_exall" ] || _exall=""
    for _ex in $_exall; do
      _exnet=$(printf '%s' "$_ex" | cut -d/ -f1)
      ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -q "$_exnet" || { _extra_miss=1; break; }
    done
  fi
  if [ "$_have" -ge 5500 ] && [ "$_dev" = "$U" ] && [ "$_oldgw" = "$_gw" ] && [ "$_extra_miss" = "0" ] && \
     ip rule show 2>/dev/null | grep -q "lookup $LOCAL_CN_TABLE"; then
    return 0
  fi
  # 国内 IPv6 出口: 自动找有真实全局 IPv6 的物理口(排除 Tailscale 的 fd7a: 和 link-local)
  # 用户场景: 家里软路由无 IPv6, 蜂窝 rmnet_dataX 才有 240e: 地址 → 国内 v6 走蜂窝, 不碰 VPS
  V6U="$V6_UPLINK"
  if [ -z "$V6U" ]; then
    # v6.11: 优先让 IPv6 跟随已验证可达的 IPv4 活跃出口 U
    if [ -n "$U" ] && \
       ip -6 -o addr show dev "$U" scope global 2>/dev/null | grep -qEv 'inet6 f[cd]|inet6 fe80' && \
       ip -6 route show table all 2>/dev/null | grep -q "default .* dev $U "; then
      V6U="$U"
    fi
  fi
  # v7.40.7: 不再“退而求其次”选别的接口。
  #   实测(两个 WiFi): wlan0 没 v6 地址, 旧逻辑就去选蜂窝 rmnet_data1,
  #   写了 3493 条 v6 路由→ 包发到蜂窝但出不去 → 应用先试 IPv6 就卡 5 秒
  #   (curl 默认 https://www.baidu.com = 000/5.0s, 加 -4 立即 200)。
  #   v6 只跟随当前活跃出口(U), 出口没 v6 就不建 v6 分流。
  _gw6=""
  [ -n "$V6U" ] && _gw6=$(ip -6 route show table all 2>/dev/null | sed -n "s/^default via \([^ %]*\).* dev $V6U .*/\1/p" | head -n1)

  # 没有网关(开机 WiFi 还没连上 / 刚切网) 就别建表。
  # 以前会退化成 "ip route add CIDR dev wlan0"(scope link): 6000 条全是废路由,
  # 表看着是满的, 但一个包都发不出去 → 全部落回 VPN → "重启后国内 App 巨慢"。
  if [ -z "$_gw" ]; then
    [ $((TICK % 30)) -eq 1 ] && vt_log "本机国内直连: $U 还没有默认网关, 等网络就绪再建表"
    return 1
  fi

  # ---- FIX(v3.0): 探测必须在 flush 之前, 失败时保留旧表 ----
  # 旧版先 flush 空整张表, 再用 "ip route add 首条 via 网关" 探路; 切网瞬间网关
  # 不可达 → 探路失败直接 return, 留下一张空表 + 仍在的 ip rule 10500 →
  # 国内流量(含咸鱼等)静默落回 VPN 出口 = "服务器丢失"的根因。
  # 现在: 先用 replace 探网关(replace 不因旧路由已存在而失败), 只有通过才 flush
  # 并批量重建; 探测失败则保留旧表, 下轮重试, 绝不留空表。
  _probe4=$( { grep -v '^#' "$CNLIST" 2>/dev/null; grep -v '^#' "$CNLIST_EXTRA" 2>/dev/null; } | grep . | head -n1)
  if [ -n "$_probe4" ]; then
    if ! ip route replace "$_probe4" via "$_gw" dev "$U" table "$LOCAL_CN_TABLE" 2>/dev/null; then
      [ $((TICK % 15)) -eq 1 ] && vt_log "本机国内直连: 网关 $_gw 暂不可达, 保留旧表等下轮(不flush)"
      return 1
    fi
  fi

  # v4.1 零空窗: 不先 flush(清空会断国内2秒), 用 route replace 原地覆盖网关。
  # 重建期间旧路由仍有效, 逐条覆盖 → 切网无中断、无"表空"瞬间。
  n=0; n6=0

  # IPv4 国内网段 (gaoyifan/china-operator-ip, BGP 每日更新)
  if [ -f "$CNLIST" ]; then
    if [ -n "$_probe4" ]; then
      # 生成用 sed 一次过: shell 里 while read + printf 循环 6000 次要 30 秒
      # (实测 mksh 每轮 ~5ms), 这才是"重启后一分多钟国内全走 VPN"的真凶。
      _bf=/data/adb/kvt-cn4.batch
      { cat "$CNLIST" 2>/dev/null; cat "$CNLIST_EXTRA" 2>/dev/null; } > /data/adb/kvt-cn4.src 2>/dev/null
      sed -n "s|^\([0-9][0-9.]*/[0-9][0-9]*\)$|route replace \1 via $_gw dev $U table $LOCAL_CN_TABLE|p" \
        /data/adb/kvt-cn4.src > "$_bf" 2>/dev/null
      rm -f /data/adb/kvt-cn4.src 2>/dev/null
      # 必须 -force: 探路那条已经存在, 不加 -force 会在第一条就中止(整表只剩 1 条路由)
      ip -force -batch "$_bf" 2>/dev/null
      rm -f "$_bf" 2>/dev/null
      n=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
    else
      vt_log "本机国内直连: 网关 $_gw 不可用, 本轮跳过(下轮重试)"
      return 1
    fi
  else
    vt_log "缺少 $CNLIST"
  fi

  # IPv6 国内网段 → 走蜂窝物理口(不是 VPS), 保持 VPS 的 IPv6/IP 干净
  if [ -n "$V6U" ] && [ -f "$CNLIST6" ]; then
    # 先试一条: 接口此刻不可用就别白跑 3447 次
    _probe=$(grep -v '^#' "$CNLIST6" 2>/dev/null | grep . | head -n1)
    _v6ok=0
    # v7.40.7 根因修复: 没有 v6 默认网关 = IPv6 根本出不去。
    #   旧版此时会退化成 "route replace CIDR dev rmnet_data1"(scope link)，写出 3493 条死路由。
    #   实测(两个 WiFi 都中招): 系统没有任何 v6 默认路由，应用先试 IPv6 就卡 5 秒
    #   (curl 默认 https://www.baidu.com = 000/5.0s，加 -4 立即 200)。
    #   现在: 没网关就清空 v6 表并跳过 → v6 立即 Network unreachable → 应用秒回 IPv4。
    if [ -z "$_gw6" ]; then
      _n6old=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
      if [ "${_n6old:-0}" -gt 0 ]; then
        ip -6 route flush table "$LOCAL_CN_TABLE" 2>/dev/null
        vt_log "国内IPv6: 没有 v6 默认网关, 已清空 v6 表($_n6old 条死路由, 避免应用卡 5 秒)"
      fi
    elif [ -n "$_probe" ]; then
      # v6.4: replace而非add —— 切网后探测路由已存在(指向旧网关), add会失败导致整个v6表跳过重建
      ip -6 route replace "$_probe" via "$_gw6" dev "$V6U" table "$LOCAL_CN_TABLE" 2>/dev/null && _v6ok=1
    fi
    if [ "$_v6ok" = "1" ]; then
      _b6=/data/adb/kvt-cn6.batch
      if [ -n "$_gw6" ]; then
        sed -n "s|^\([0-9a-fA-F:][0-9a-fA-F:]*/[0-9][0-9]*\)\$|route replace \1 via $_gw6 dev $V6U table $LOCAL_CN_TABLE|p" \
          "$CNLIST6" > "$_b6" 2>/dev/null
      else
        sed -n "s|^\([0-9a-fA-F:][0-9a-fA-F:]*/[0-9][0-9]*\)\$|route replace \1 dev $V6U table $LOCAL_CN_TABLE|p" \
          "$CNLIST6" > "$_b6" 2>/dev/null
      fi
      ip -6 -force -batch "$_b6" 2>/dev/null
      rm -f "$_b6" 2>/dev/null
      n6=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
      vt_log "国内IPv6出口=$V6U 网关=$_gw6 共 $n6 条"
    else
      [ -n "$_gw6" ] && vt_log "国内IPv6: $V6U 当前不可用, 跳过(不影响IPv4分流)"
    fi
  else
    # 当前网络没有可用 v6 → 清掉旧 v6 表: 让 v6 立即 Network unreachable, 应用秒回 IPv4
    _n6old=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
    if [ "${_n6old:-0}" -gt 0 ]; then
      ip -6 route flush table "$LOCAL_CN_TABLE" 2>/dev/null
      vt_log "国内IPv6: 当前出口无 v6, 已清空 v6 表($_n6old 条, 避免应用卡 5 秒)"
    fi
  fi

  # 高优先级规则: 访问国内IP(IPv4+IPv6)时先查这张表(13001之前), 命中就直连
  if ! ip rule show 2>/dev/null | grep -q "lookup $LOCAL_CN_TABLE"; then
    ip rule add from all lookup "$LOCAL_CN_TABLE" pref "$LOCAL_CN_PREF" 2>/dev/null
  fi
  if ! ip -6 rule show 2>/dev/null | grep -q "lookup $LOCAL_CN_TABLE"; then
    ip -6 rule add from all lookup "$LOCAL_CN_TABLE" pref "$LOCAL_CN_PREF" 2>/dev/null
  fi
  vt_log "本机国内直连已开: IPv4=$n IPv6=$n6 条, 出口=$U (优先于VPN的13001)"
  [ "$n" -gt 0 ]
}

# ---- DNS 防污染(独立能力, 与热点/本机分流无关) ----
# 实测结论(2026-11-25): 路由/出口都没问题, 真正让 YouTube 打不开的是 DNS 污染。
#   系统 DNS 把 www.youtube.com 解析成 185.45.5.35(假IP), 该IP怎么走都到不了 YouTube;
#   同一时刻用 DoH(dns.google, 走隧道443) 取到 142.251.152.4, 直连 HTTP 200。
# 因此核心手段 = 私人DNS(DoT over 853, 走隧道 → 一定通), hosts 只作兜底。
DNS_HOSTS=/data/adb/kvt-hosts        # 我们维护的 hosts(含 DoH 拿到的真实IP)
SYS_HOSTS=/system/etc/hosts
HOSTS_UPDATER="$MODDIR/bin/hosts-update.sh"

dns_cur_mode() { settings get global private_dns_mode 2>/dev/null; }
dns_cur_spec() { settings get global private_dns_specifier 2>/dev/null; }

# 解析 www.youtube.com, 判断是否拿到 Google 真实网段(说明没被污染)
# 注意必须严格匹配 4 段 IP: ping 首行是 "PING x (1.2.3.4) 56(84) bytes",
# 宽松的 [0-9.]* 会把 "84" 也抓出来, 导致面板误报
dns_probe_ip() {
  # v7.40: 先直接查 DNS 拿 A 记录。实测 ping www.youtube.com 每次 2034 ms
  #   (等 ICMP 回包超时), 而这里只需要解析结果; DNS 查询只要几十毫秒。
  #   5353 没应答(guard 没跑)时才退回原来的 ping 写法。
  # v7.40: 加 20 秒结果缓存 —— 守护每 5 轮问一次, 实测冷启动时 chinadns-ng
  #   要 1~3 秒才回(要等国内外两侧上游赛跑), 缓存后 20 秒只真查一次。
  _dc=/data/adb/kvt-dnsprobe.cache
  _dn=$(date +%s 2>/dev/null)
  _ct=""; _cip=""
  [ -s "$_dc" ] && { read -r _ct _cip < "$_dc"; }
  case "$_ct" in ''|*[!0-9]*) _ct="" ;; esac
  if [ -n "$_ct" ] && [ -n "$_cip" ] && [ $(( _dn - _ct )) -lt 20 ] && [ $(( _dn - _ct )) -ge 0 ]; then
    printf '%s\n' "$_cip"; return 0
  fi
  _dq='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07youtube\x03com\x00\x00\x01\x00\x01'
  _dh=$(printf "$_dq" | timeout 3 nc -u -w2 127.0.0.1 5353 2>/dev/null | od -An -tu1 2>/dev/null | tr '\n' ' ')
  _dip=$(printf '%s' "$_dh" | awk '{for(i=1;i<=NF;i++)b[i]=$i;n=NF;
    for(i=1;i<=n-15;i++) if(b[i]==192&&b[i+1]==12&&b[i+2]==0&&b[i+3]==1&&b[i+4]==0&&b[i+5]==1){
      printf "%d.%d.%d.%d",b[i+12],b[i+13],b[i+14],b[i+15]; exit}
    for(i=1;i<=n-13;i++) if(b[i]==0&&b[i+1]==1&&b[i+2]==0&&b[i+3]==1&&b[i+8]==0&&b[i+9]==4){
      printf "%d.%d.%d.%d",b[i+10],b[i+11],b[i+12],b[i+13]; exit}}')
  [ -n "$_dip" ] && {
    printf '%s %s\n' "$_dn" "$_dip" > "$_dc" 2>/dev/null
    # 缓存最多 3 条, 免得多进程同时写乱
    printf '%s\n' "$_dip"; return 0
  }
  _dp=$(timeout 2 ping -c1 -W1 www.youtube.com </dev/null 2>/dev/null | head -n1 | \
    sed -n 's/.*(\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p' | head -n1)
  [ -n "$_dp" ] && printf '%s %s\n' "$_dn" "$_dp" > "$_dc" 2>/dev/null
  printf '%s\n' "$_dp"
}

dns_is_clean() {
  ip=$(dns_probe_ip)
  [ -n "$ip" ] || return 1
  case "$ip" in
    142.250.*|142.251.*|172.217.*|216.58.*|74.125.*|108.177.*|64.233.*|173.194.*|209.85.*)
      return 0 ;;
  esac
  return 1
}

# 应用 hosts 兜底。注意: Android 13+ 的 DNS 解析走 netd/dnsresolver, 运行时 bind-mount
# /system/etc/hosts 几乎不生效(实测 hosts 里写着真实IP, ping 仍返回污染IP)。
# 所以这里只写进模块的 system/etc/hosts, 由 KernelSU 在**开机时** overlay 才真正生效。
# DoT 才是主路径, 这里只是开机兜底。
apply_dns_hosts() {
  [ "$DNS_FIX" = "1" ] || return 0
  [ -x "$HOSTS_UPDATER" ] || return 1
  OUT_FILE="$MODDIR/system/etc/hosts"
  sh "$HOSTS_UPDATER" update >/dev/null 2>&1 || return 1
  [ -f "$DNS_HOSTS" ] || return 1
  mkdir -p "$MODDIR/system/etc" 2>/dev/null
  if cp -f "$DNS_HOSTS" "$OUT_FILE" 2>/dev/null; then
    chmod 644 "$OUT_FILE" 2>/dev/null
    HOSTS_MOUNTED=0
    vt_log "DNS兜底: 已写入模块 hosts ($(wc -l < "$OUT_FILE" 2>/dev/null) 行, 重启后 overlay 生效)"
  fi
}

dns_restore() {
  # 删掉所有候选上游的 dnat 规则(主上游/备用上游都清, 否则卸载后仍有一条残留)
  dns_dnat_flush
  # IPv6 侧的拒绝/v6 DNAT 也要撤掉, 否则卸载后 v6 DNS 仍然不通
  dns_v6_reject_off
  rm -f "$DNS_UP_FILE" 2>/dev/null
  if [ "$(dns_cur_mode)" != "opportunistic" ] || [ "$(dns_cur_spec)" != "null" -a -n "$(dns_cur_spec)" ]; then
    settings put global private_dns_mode opportunistic 2>/dev/null
    settings put global private_dns_specifier "" 2>/dev/null
    vt_log "DNS: 已恢复系统默认(opportunistic)"
  fi
  # 清掉旧版本可能残留的 bind 挂载
  mount 2>/dev/null | grep -q " $SYS_HOSTS " && umount "$SYS_HOSTS" 2>/dev/null
  HOSTS_MOUNTED=0
}

# 一键修复 DNS 污染(面板「刷新修复」按钮): 对齐系统侧 → 清 netd 解析缓存 → 复测。
# 清缓存手段说明: 实测本机 toybox 上 `ndc resolver` 不认命令(500 Command not recognized)、
# `cmd dnsresolver flushnet` binder 事务失败, 所以只能靠 net.dnschange 变值促使 netd
# 丢弃缓存条目; 连刷 3 次覆盖所有 netId(手机同时有 wlan0/rmnet 多个 network)。
dns_repair() {
  _r_before=$(dns_probe_ip)
  # 1) 系统侧对齐(私人DNS=off / MagicDNS 开 / TCP53 入代理) + v6 REJECT + 清历史 DNAT 残留
  dns_dnat_flush >/dev/null 2>&1
  dns_v6_reject_on >/dev/null 2>&1
  dns_align_off
  # 2) 清 netd 缓存
  _ri=0
  while [ "$_ri" -lt 3 ]; do
    setprop net.dnschange "$(( $(date +%s) % 1000000 + _ri * 7 + 11 ))" 2>/dev/null
    _ri=$((_ri+1))
    sleep 1
  done
  # 3) 复测并刷新面板缓存
  _r_after=$(dns_probe_ip)
  printf '%s\n' "${_r_after:--}" > "$YTF" 2>/dev/null
  if dns_is_clean; then
    vt_log "DNS修复: 完成, 解析已干净 (${_r_before:-none} -> $_r_after)"
    printf 'ok ip=%s before=%s\n' "$_r_after" "${_r_before:--}"
    return 0
  fi
  vt_log "DNS修复: 仍不干净 (ip=${_r_after:-none}), 检查隧道/出口节点"
  printf 'dirty ip=%s before=%s\n' "${_r_after:-none}" "${_r_before:--}"
  return 1
}

# 面板「一键修复」: 不接电脑时的自救入口, 比 dnsrepair 多两层。
# 层次:
#   ① 系统 DNS 侧对齐(private_dns=off + MagicDNS 开 + UDP/TCP53 入代理) + 撤历史 DNAT
#   ② 清 netd 解析缓存(本机没有能用的 flush 命令, 只能靠 net.dnschange 变值)
#   ③ 隧道/核心没了 → Tailscale 补 accept-dns, 没 Tailscale 就按开关拉起 NetProxy
#   ④ 还脏 → hosts 兜底再复测
# 输出: 第一行 "ok|dirty ip=... before=... steps=..." 供面板解析
net_heal() {
  _steps=""
  _before=$(dns_probe_ip)
  dns_dnat_flush >/dev/null 2>&1
  dns_v6_reject_on >/dev/null 2>&1
  dns_align_off
  _steps="dns"

  _ri=0
  while [ "$_ri" -lt 3 ]; do
    setprop net.dnschange "$(( $(date +%s) % 1000000 + _ri * 7 + 11 ))" 2>/dev/null
    _ri=$((_ri+1)); sleep 1
  done
  _steps="$_steps,flush"

  if ! detect_vpn >/dev/null 2>&1; then
    _tb=$(kvt_tailscale_bin 2>/dev/null)
    if [ -n "$_tb" ] && ip link show tailscale0 >/dev/null 2>&1; then
      # 接口在但没 IPv4 = 隧道没连上。只做不阻塞的 DNS 修复, 连接状态归 Tailscale App
      "$_tb" set --accept-dns=true >/dev/null 2>&1
      _steps="$_steps,ts-dns"
    elif [ -x "$NP_CTL" ] && [ "${NP_WANT:-1}" = "1" ]; then
      np_start >/dev/null 2>&1 && { _steps="$_steps,np"; sleep 2; }
    fi
  fi

  _after=$(dns_probe_ip)
  if ! dns_is_clean; then
    # hosts 兜底(开机 overlay 才完全生效, 但先写上, 下次开机就干净了)
    apply_dns_hosts >/dev/null 2>&1
    setprop net.dnschange "$(( $(date +%s) % 1000000 + 37 ))" 2>/dev/null
    sleep 1
    _after=$(dns_probe_ip)
    _steps="$_steps,hosts"
  fi

  # 网络侧修好了, 顺手把域名定向的 /32 路由重建一次:
  # 换网/隧道重连后网关会变, 旧路由指向死路 → 表现为"域名填了但打不开"。
  # v3.6: 一键修复不 ping 域名(避免卡住), 用缓存重建域名/应用直连路由
  dom_rebuild_cache >/dev/null 2>&1
  _steps="$_steps,dom(rebuilt)"
  if [ -s "$APP_CONF" ]; then
    app_apply >/dev/null 2>&1
    _steps="$_steps,app(${APP_N}ok/${APP_BAD}bad)"
  fi

  printf '%s\n' "${_after:--}" > "$YTF" 2>/dev/null
  if dns_is_clean; then
    vt_log "一键修复: 完成(${_before:-none} -> $_after) 步骤=$_steps"
    printf 'ok ip=%s before=%s steps=%s\n' "$_after" "${_before:--}" "$_steps"
    return 0
  fi
  vt_log "一键修复: 仍不干净(ip=${_after:-none}) 步骤=$_steps, 需要检查出口节点"
  printf 'dirty ip=%s before=%s steps=%s\n' "${_after:-none}" "${_before:--}" "$_steps"
  return 1
}

# 网络就绪判定(不依赖 DNS): 有默认路由 + 至少能 ping 通一个外网锚点。
# 注意不能只 ping 223.5.5.5: 国外网络/部分运营商封 ICMP 或到阿里 DNS 绕远,
# 那样会把"其实能上网"误判成没网, DNS 永远不接管(国外出差就断在这)。
net_ready() {
  ip route get 223.5.5.5 >/dev/null 2>&1 || ip route show default 2>/dev/null | grep -q . || return 1
  for _t in 223.5.5.5 1.1.1.1 8.8.8.8; do
    ping -c1 -W2 "$_t" >/dev/null 2>&1 && return 0
  done
  # 都不通也可能只是 ICMP 全封: 有默认路由 + 有 DNS 服务器配置就先当作可用
  ip route show default 2>/dev/null | grep -q . && return 0
  return 1
}

# ---- v4.6 切网自动修复器 ----
# 切网/重启后主动验证网络是否真的可用, 不可用就自动修复, 直到恢复。
# 轻量: 不 ping 域名(避免卡死), 用网关ICMP + 国内表条数判断; 修复用缓存重建+刷netd。
NET_HEAL_FAIL=0
HEAL_COOLDOWN=0

# ---- v4.7 真实网络探测(修复假阳性) ----
# 判据: 用系统DNS能否解析国内域名 + 是否有可用默认路由。
# 不再用"国内表>=5500条"这种静态判据(表在但网关死了会假阳性→永不修复)。
net_probe_ok() {
  # v7.40: 把"网络通"和"DNS 通"拆开。旧版第一关就 ping 域名(依赖 DNS),
  #   DNS 一抖就判成"断网" → 深度重建 2.4 秒 + 刷缓存, 越修越忙
  #   (实测 31 小时里 11 次深度重建, 大概率都是 DNS 抖动误触)。
  ip route show table all 2>/dev/null | grep -q '^default' || return 1
  for _t in 223.5.5.5 1.1.1.1; do
    timeout 2 ping -c1 -W1 "$_t" </dev/null >/dev/null 2>&1 && return 0
  done
  # ICMP 全被封时退回 DNS 探测(两者都失败才算真断网)
  timeout 2 ping -c1 -W1 www.baidu.com </dev/null >/dev/null 2>&1
}

# ---- v4.7 切网自动修复(带完整防护, 不死等) ----
net_autoheal() {
  # 每轮(TICK)只执行一次, 避免切网事件+主循环同轮重复调用导致计数翻倍
  [ "${_heal_tick:-}" = "${TICK:-0}" ] && return 0
  _heal_tick="${TICK:-0}"
  # v7.1 性能修复: 网络已正常时每10秒才 ping 一次域名(原每1秒ping, 阻塞守护循环最多6秒,
  # 与同文件"守护不ping域名"原则冲突)。
  # 例外: 失败/修复态、或切网强制标志 HEAL_FORCE=1 时不节流, 保证切网立即验证。
  if [ "${NET_HEAL_FAIL:-0}" -eq 0 ] && [ "${HEAL_FORCE:-0}" != "1" ] && [ $(( ${TICK:-0} % 10 )) -ne 0 ]; then
    return 0
  fi
  HEAL_FORCE=0   # 强制探测只生效一次
  # 探测前先退避(冷却期跳过, 避免频繁探测+修复)
  if [ "$HEAL_COOLDOWN" -gt 0 ]; then
    HEAL_COOLDOWN=$((HEAL_COOLDOWN-1))
    return 0
  fi
  # 网络正常: 清零失败计数, 立即返回
  if net_probe_ok; then
    [ "$NET_HEAL_FAIL" -gt 0 ] && vt_log "自动修复: 网络已恢复正常 ✓"
    NET_HEAL_FAIL=0
    return 0
  fi

  # 连续失败次数 +1, 分级修复策略
  NET_HEAL_FAIL=$((NET_HEAL_FAIL+1))
  vt_log "自动修复: 网络不通(连续$NET_HEAL_FAIL次), 开始修复"

  # 轻量修复(每次都做): DNS生命线 + 刷netd缓存
  dns_failopen_guard
  setprop net.dnschange "$(( $(date +%s) % 1000000 ))" 2>/dev/null

  # 深度修复(第1次 + 之后每3次): 重建路由(耗时操作, 不频繁)
  case "$NET_HEAL_FAIL" in
    1|4|7|10)
      vt_log "自动修复: 深度重建(国内表+域名+应用)"
      apply_local_cn >/dev/null 2>&1
      dom_rebuild_cache >/dev/null 2>&1
      [ -f "$APP_CONF" ] && app_apply >/dev/null 2>&1
      ;;
  esac

  # 修复后重探测
  if net_probe_ok; then
    NET_HEAL_FAIL=0
    HEAL_COOLDOWN=0
    _heal_given_up=0
    vt_log "自动修复: 网络已恢复 ✓"
  else
    # 指数退避冷却: 失败越多等越久(2^n轮, 上限30轮≈30秒), 避免死等刷屏
    _cd=$(( 2 * NET_HEAL_FAIL ))
    [ "$_cd" -gt 30 ] && _cd=30
    HEAL_COOLDOWN=$_cd
    # 连续失败太多(>=12), 说明不是模块能修的(SIM欠费/运营商故障), 停止重建只保DNS
    if [ "$NET_HEAL_FAIL" -ge 12 ]; then
      [ "${_heal_given_up:-0}" = "0" ] && {
        vt_log "自动修复: 连续失败12次, 疑似运营商/欠费/SIM问题, 停止深度重建(仅保DNS通道)"
        _heal_given_up=1
      }
      NET_HEAL_FAIL=12
    fi
  fi
}

# ---- v5.2 切网后 DNS 污染自动修复器 ----
# 背景: v3.6 起守护默认不主动 ping 域名(防卡死), 切网后只做规则对齐(dns_apply),
#       不刷 netd 缓存、不验证解析是否被污染。本机没有可用的 flush 命令,
#       被污染的 IP 会一直留在 netd 缓存里 → 表现为"切网后域名解析到假 IP、打不开",
#       只有手动点面板"一键修复"才好。这里补上自动巡检:
#   - 低频: 每 15 轮(约15秒)才探测一次, 且带 timeout, 遵守"守护不 ping 域名"的性能铁律;
#   - 只在隧道健康(FO=0)且 off 模式下工作, 绝不碰 fail-open 降级态的 DNS 链(否则断网);
#   - 探测失败(空 IP)不算污染(可能临时超时), 只有拿到明确的脏 IP 才动手;
#   - 复用 dns_repair(对齐系统侧+刷3次 net.dnschange) 的成熟手段;
#   - 切网事件可 kick 强制立即巡检一次;
#   - 连续 3 次修不干净则长冷却(60轮), 避免死等刷屏(沿用 v4.7 放弃思想)。
# v5.4: 用 :- 默认写法, 避免配置热重载(conf)意外覆盖运行时状态
POLL_BAD=${POLL_BAD:-0}           # 连续探测到污染的次数
POLL_COOLDOWN=${POLL_COOLDOWN:-0} # 冷却倒计时(轮)
POLL_URGENT=${POLL_URGENT:-0}     # 切网后置1: 下一轮立即巡检(不等15秒节流)

# 切网时调用: 清掉冷却+置紧急标志, 让下一轮主循环立刻巡检污染
dns_pollution_kick() {
  POLL_COOLDOWN=0
  POLL_BAD=0
  POLL_URGENT=1
}

dns_pollution_guard() {
  [ "${DNS_FIX:-1}" = "1" ] || return 0
  # 默认 off 模式才靠隧道 MagicDNS 解析, 这才是污染高发场景;
  # dnat/dot 模式各有自己的 dns_guard 校验链路, 不重复介入避免打架。
  [ "${DNS_MODE:-off}" = "off" ] || return 0
  # === 最高优先级: 无VPN/降级态(FO=1)完全交还系统 DNS, 一个字节都不碰 ===
  # 这是"切网时底层网络照常运行"的保证: 降级态的 KVT_FO ACCEPT 是保命链,
  # 任何 dns_align_off/REJECT 都可能把它挤掉导致全网断, 故直接短路。
  # v5.4: 早退时清掉URGENT, 避免切网恰逢降级时标志残留到VPN恢复后多触发一次
  [ "$(cat "$FO_STATUS" 2>/dev/null)" = "1" ] && { POLL_URGENT=0; return 0; }
  # 隧道不健康(接口/IP/1053/出口任一不满足)时不修: 修了也没有干净上游,
  # 交给 fail-open/net_autoheal 处理, 避免把查询送进死代理。
  fo_tunnel_ok || { POLL_URGENT=0; return 0; }

  # 冷却期只递减不探测(修不干净时避免刷屏/反复阻塞)
  if [ "$POLL_COOLDOWN" -gt 0 ]; then
    POLL_COOLDOWN=$((POLL_COOLDOWN-1))
    return 0
  fi
  # 平时每 15 轮(约15秒)才探一次; 切网 kick 的紧急标志下立即探一次。
  # 单次探测 timeout 4(本机 ping -W2 实测需~3秒, 2秒会误判无网); 修复含3秒刷缓存+复测,
  # 单次最坏约11秒, 但15秒节流+冷却确保不频繁, 不影响切网响应。
  if [ "$POLL_URGENT" != "1" ] && [ $(( ${TICK:-0} % 15 )) -ne 0 ]; then
    return 0
  fi
  POLL_URGENT=0

  _pi=$(timeout 4 ping -c1 -W2 www.youtube.com </dev/null 2>/dev/null | head -n1 | \
    sed -n 's/.*(\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p')
  [ -n "$_pi" ] || return 0
  # 拿到干净段 = 没被污染, 清零计数返回
  case "$_pi" in
    142.250.*|142.251.*|172.217.*|216.58.*|74.125.*|108.177.*|64.233.*|173.194.*|209.85.*)
      POLL_BAD=0
      return 0 ;;
  esac

  # === 确认被污染且隧道健康: 自动修复(有VPN才做, 保护VPS IP与账号) ===
  POLL_BAD=$((POLL_BAD+1))
  vt_log "DNS污染自愈: $_pi 被污染, 第${POLL_BAD}次修复(保护VPS/账号)"
  # ① 对齐系统侧: private_dns=off + MagicDNS开 + UDP/TCP53 进 shellscaled 隧道代理。
  #    这一步保证 DNS 查询经隧道(1053→exit node DoH)解析, 不向运营商明文泄露 VPS IP。
  dns_align_off
  # ② 刷 netd 解析缓存: 本机无可用 flush 命令, 只能靠 net.dnschange 变值促使丢弃;
  #    连刷 3 次覆盖 wlan0/rmnet 多个 netId(与 dns_repair 同款, 但去掉多余探测)。
  _ri=0
  while [ "$_ri" -lt 3 ]; do
    setprop net.dnschange "$(( $(date +%s) % 1000000 + _ri * 7 + 11 ))" 2>/dev/null
    _ri=$((_ri+1)); sleep 1
  done
  # ③ 复测一次(timeout 4): 判断是否恢复干净
  _pi2=$(timeout 4 ping -c1 -W2 www.youtube.com </dev/null 2>/dev/null | head -n1 | \
    sed -n 's/.*(\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p')
  case "$_pi2" in
    142.250.*|142.251.*|172.217.*|216.58.*|74.125.*|108.177.*|64.233.*|173.194.*|209.85.*)
      vt_log "DNS污染自愈: 修复成功 ✓ ($_pi -> $_pi2)"
      POLL_BAD=0; POLL_COOLDOWN=0 ;;
    *)
      if [ "$POLL_BAD" -ge 3 ]; then
        # 连续3次修不干净 = 出口节点/隧道侧问题(非本模块可修), 长冷却交一键修复
        vt_log "DNS污染自愈: 连续3次未恢复, 疑似出口/隧道问题, 暂停巡检"
        POLL_BAD=0; POLL_COOLDOWN=60
      else
        POLL_COOLDOWN=4
      fi ;;
  esac
}

# 国内域名都解析不出来 = 真的断网了(才会出现"无法连接私人DNS")
dns_total_dead() {
  ip=$(ping -c1 -W2 www.baidu.com 2>/dev/null | head -n1 | \
    sed -n 's/.*(\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p' | head -n1)
  [ -z "$ip" ]
}

# ---- dnat 模式: 系统明文DNS全部改送到 DNS_UPSTREAM, 由它经隧道解析 ----
# 为什么用它: 私人DNS(dot)解析虽然干净, 但隧道一抖动系统就弹"无法访问私人DNS",
# 而且会短暂断网。dnat 模式把 private_dns 设成 off(系统不验证也就不会弹通知),
# 再把 53 端口 DNAT 到 8.8.8.8 —— 8.8.8.8 不在国内直连表里, 自然走 VPN 出口,
# 运营商看不到明文查询, 也就没法污染。实测 youtube/tiktok/reddit 全部拿到真实IP。
dns_dnat_rule_ok() {
  iptables -t nat -C OUTPUT -p udp --dport 53 -j DNAT --to-destination "$DNS_UP_ACTIVE:53" 2>/dev/null || return 1
  iptables -t nat -C OUTPUT -p tcp --dport 53 -j DNAT --to-destination "$DNS_UP_ACTIVE:53" 2>/dev/null || return 1
  # 光"存在"不够: shellscaled 重启会把它的 REDIRECT(到1053) 插到最前面,
  # 那样 53 全被它劫走(返回污染IP), 我们的规则永远不命中。必须是链里第一条 53 规则。
  first=$(iptables -t nat -S OUTPUT 2>/dev/null | grep "dport 53" | head -n1)
  case "$first" in
    *DNAT*) return 0 ;;
  esac
  return 1
}

# 删掉所有候选上游的 53 DNAT(换上游/卸载时必须清干净, 否则会残留两条互相打架)
# 注意: 循环变量必须用独立名字。这里以前也叫 _u, 结果把调用方的循环变量覆盖成本列表
# 最后一项(9.9.9.9), 导致主上游 8.8.8.8 从来没被真正测过、永远用最后一个备选。
dns_dnat_flush() {
  for _fu in $DNS_UPSTREAM $DNS_UPSTREAM_ALT; do
    [ -n "$_fu" ] || continue
    i=0
    while [ $i -lt 4 ] && iptables -t nat -D OUTPUT -p udp --dport 53 -j DNAT --to-destination "$_fu:53" 2>/dev/null; do i=$((i+1)); done
    i=0
    while [ $i -lt 4 ] && iptables -t nat -D OUTPUT -p tcp --dport 53 -j DNAT --to-destination "$_fu:53" 2>/dev/null; do i=$((i+1)); done
  done
}

# ---- IPv6 DNS: 直接拒绝, 逼解析器立刻走 IPv4 ----
# 实测(2026-11-26): WiFi 下发的第一个 DNS 是链路本地 IPv6(fe80::a:1), 而手机/WiFi 没有
# 可用的 IPv6 出口 → 查询被黑洞, Android 死等 5 秒超时才回落到 IPv4 服务器。
# 表现: 每个新域名都慢 5 秒, 西瓜视频/抖音这类要拉十几个域名的 App 卡到不能用。
# 给它一个 ICMPv6 port-unreachable, 解析器会立即换下一个(v4)服务器。
# 只有在"存在 IPv4 默认路由"时才这么做, 免得纯 IPv6 网络彻底没 DNS。
dns_v6_reject_ok() {
  # 用 -S 文本匹配而不是 -C: 实测本机 toybox ip6tables 的 -C 对
  # "--dport 53 -j REJECT --reject-with icmp6-port-unreachable" 判定不稳定,
  # 会误判"不存在"→ 每 10 秒重复 -I 一条, 规则无限累积(实测已出现 2 条)。
  ip6tables -w 1 -S OUTPUT 2>/dev/null | grep -q -- '--dport 53 -j REJECT'
}

dns_v6_reject_on() {
  # FIX(2026-11-27): Android 主表通常没有 default(都在策略表 wlan0/rmnet_dataX),
  # 旧版只看 `ip route show default` 会误判"没网"→ REJECT 规则永远装不上 →
  # DNS 走 fe80::1 被污染。改成和 dns_guard 一致: 查所有策略表的物理默认路由。
  ip route show table all 2>/dev/null | grep '^default' | grep -vE 'dev (tailscale0|dummy0|tun|netproxy|reroute)' | grep -q . || return 1
  # 已有规则时顺手去重(只留一条), 避免历史版本累积的多余规则拖慢包处理
  # v7.39: 读失败(xtables 锁被占时 -S 返回空且 rc≠0)不能当成"0 条"去插入,
  #   否则会重复累积(实测 1000 次调用有 7 次锁失败)。读和写都加 -w。
  _v6out=$(ip6tables -w 1 -S OUTPUT 2>/dev/null) || return 1
  [ -n "$_v6out" ] || return 1
  _vn=$(printf '%s\n' "$_v6out" | grep -c -- '--dport 53 -j REJECT')
  if [ "$_vn" -ge 1 ]; then
    _vi=1
    while [ "$_vi" -lt "$_vn" ]; do
      ip6tables -w 1 -D OUTPUT -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || break
      _vi=$((_vi+1))
    done
    return 0
  fi
  ip6tables -w 1 -I OUTPUT 1 -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || return 1
  return 0
}

dns_v6_reject_off() {
  i=0
  while [ $i -lt 4 ] && ip6tables -w 1 -D OUTPUT -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do i=$((i+1)); done
  # 老版本装过 v6 DNAT, 一并清掉(它会指向一个不可达的 v6 服务器, 同样是黑洞)
  if [ -n "$DNS_UPSTREAM6" ]; then
    i=0
    while [ $i -lt 4 ] && ip6tables -t nat -D OUTPUT -p udp --dport 53 -j DNAT --to-destination "$DNS_UPSTREAM6" 2>/dev/null; do i=$((i+1)); done
  fi
}

# ---- DNS_MODE=off 专用: 让系统别和隧道抢 DNS ----
# 根因(2026-11-27 实测): private_dns_mode=opportunistic 时系统会对运营商 DNS 试 DoT(853),
# 而 853 不匹配任何 "dport 53" 规则 → 直接走物理网卡 → 被投毒。
# 铁证: youtube/reddit 同时解析到 174.132.167.252(同一个假IP), 而 root shell(走 table 52)
# 用 nc 直查 1053/100.100.100.100/223.5.5.5 全部返回真实 142.251.x。
# 只有 private_dns=off 才会老实发明文 53 → 被 shellscaled_dns 重定向到 127.0.0.1:1053
# (MagicDNS 代理) → 经隧道解析干净。实测改完 curl google/youtube 全部 200。
# 另两处配套: ① MagicDNS(CorpDNS) 可能被关, 那 1053 就没有干净上游 → 补开;
#             ② nat OUTPUT 原来只有 udp 53, 走 TCP 回退的解析器会漏 → 一并纳入代理。
kvt_tailscale_bin() {
  for _tb in "$(command -v tailscale 2>/dev/null)" /system/bin/tailscale \
             /data/adb/modules/shellscaled/system/bin/tailscale; do
    [ -n "$_tb" ] && [ -x "$_tb" ] && { printf '%s' "$_tb"; return 0; }
  done
  return 1
}

dns_align_off() {
  # v3.9 简化: 私人DNS恒定 off。off=系统用普通DNS(永远可用,切换网络不断网);
  #            有VPN时避免DoT/853绕过隧道泄露; 无VPN时普通DNS也能上网。
  # 不再有 DoT/native 反复横跳(netd狂重置)——那是断网根源。
  _pd=$(settings get global private_dns_mode 2>/dev/null)
  case "$_pd" in
    off) ;;
    *)
      settings put global private_dns_mode off 2>/dev/null
      settings put global private_dns_specifier "" 2>/dev/null
      vt_log "DNS: 私人DNS设off(保证切换网络不断网)"
      ;;
  esac
  # 2) Tailscale MagicDNS 必须开着(1053 代理的干净上游)
  _tsb=$(kvt_tailscale_bin)
  if [ -n "$_tsb" ]; then
    _cd=$("$_tsb" debug prefs 2>/dev/null | sed -n 's/.*"CorpDNS": *\([a-z]*\).*/\1/p' | head -n1)
    if [ "$_cd" = "false" ]; then
      "$_tsb" set --accept-dns=true >/dev/null 2>&1 && \
        vt_log "DNS: 已开启 Tailscale MagicDNS(1053 代理需要干净上游)"
    fi
  fi
  # 3) UDP/TCP 53 都必须进 MagicDNS 代理。
  # v4.8: 只有隧道可用时才插 shellscaled 跳转 —— 无VPN时1053没上游,
  # 插了会把DNS送进死代理断网(net_heal/dns_repair会绕过dns_apply直接调这里)。
  if ! fo_tunnel_ok; then
    return 0
  fi
  # v6.3: chinadns-guard(DNS域名分流)运行时, 全机53由它统一REDIRECT到5353按域名分流,
  # 这里绝不能再插 shellscaled_dns 跳转 —— 否则两个守护反复删改nat OUTPUT链首,
  # 产生规则空窗期, 包漏到1053(海外视角)导致国内域名间歇性拿到海外IP(实测)。
  # 判断依据: guard的单实例锁文件 + 进程cmdline, 与watchdog判活同款(PID复用防护)。
  _cdp=$(cat /data/adb/kvt-chinadns.lock/pid 2>/dev/null)
  if [ -n "$_cdp" ] && [ -d "/proc/$_cdp" ] && \
     tr '\0' ' ' < "/proc/$_cdp/cmdline" 2>/dev/null | grep -q 'chinadns-guard.sh'; then
    return 0
  fi
  if iptables -t nat -L shellscaled_dns -n >/dev/null 2>&1; then
    for _proto in udp tcp; do
      # v5.6: 去重幂等 —— 旧逻辑"-C 不存在才 -I"在多进程并发(守护+面板修复)时
      # 两边都判不存在然后都插入, 实测 nat OUTPUT 累积出 3 条 dport53 跳转。
      # 改成先删光该协议所有跳转(最多5条), 再插1条, 保证任何情况下恰好一条。
      _di=0
      while [ $_di -lt 5 ] && iptables -t nat -D OUTPUT -p "$_proto" -m "$_proto" --dport 53 -j shellscaled_dns 2>/dev/null; do _di=$((_di+1)); done
      # v5.9: 插到"保命链+直连DNS例外"之后(旧版固定-I 1 会把直连例外挤到后面失效)
      _jpos=$(nat_dns_jump_pos)
      iptables -t nat -I OUTPUT "$_jpos" -p "$_proto" -m "$_proto" --dport 53 -j shellscaled_dns 2>/dev/null
    done
  fi
  return 0
}

dns_dnat_install() {  # $1=上游IP: 把 53 全部改送它, 并抢到链首
  _up="$1"
  dns_dnat_flush
  iptables -t nat -I OUTPUT 1 -p udp --dport 53 -j DNAT --to-destination "$_up:53" 2>/dev/null
  iptables -t nat -I OUTPUT 1 -p tcp --dport 53 -j DNAT --to-destination "$_up:53" 2>/dev/null
  # IPv6 侧不再 DNAT(见上面注释), 直接拒绝换取"立刻回落 v4"
  dns_v6_reject_on
}

# DNS 上游是否"能用": 核心指标是**响应速度**, 不是能不能解析出某个缓存过的域名。
# 以前用 ping www.baidu.com 判断 —— Android 有 DNS 缓存, 换了上游照样秒回,
# 于是把已经在黑洞的上游误判成健康(实测把 8.8.8.8 换成了 9.9.9.9, 每个域名解析 5 秒)。
# 现在用一个随机名字(必然查不到, 但不该卡住), 2 秒内给答复就算通。
dns_probe_any() {
  # v7.39 修: 旧版只剩 return 1(恒失败) → dnat/dot 模式把所有上游都判成不可用,
  #   永远走"全都不通"分支(撤规则 + private_dns=opportunistic)。
  #   另外用 ping 域名测上游本身不对: ICMP 可能被封, 且 ping 走的是系统解析器。
  # 现在直接给当前候选上游发一个 UDP DNS 查询: 3 秒内拿到任意应答就算通。
  # v7.39 注意: 若 nat OUTPUT 里有 53→5353 的劫持, 发给任何地址的查询都会被改写,
  #   这时“能应答”只能证明 5353 可用, 所以直接测 5353(系统的真实路径)。
  #   只有没有劫持时才测候选上游本身。
  _ptgt="${DNS_UP_ACTIVE:-}"
  _pport=53
  if iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -q -- 'REDIRECT --to-ports 5353'; then
    _ptgt=127.0.0.1
    _pport=5353
  fi
  [ -n "$_ptgt" ] || return 1
  _pq='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07baidu\x03com\x00\x00\x01\x00\x01'
  _pr=$(printf "$_pq" | timeout 3 nc -u -w2 "$_ptgt" "$_pport" 2>/dev/null | od -An -tx1 2>/dev/null | head -n1 | tr -d ' \n')
  [ -n "$_pr" ] || return 1
  # 必须是一份 DNS 应答: flags 首字节最高位 QR=1(即 hex 第 5 位是 8-f)
  case "$(printf '%s' "$_pr" | cut -c5)" in
    8|9|a|b|c|d|e|f|A|B|C|D|E|F) return 0 ;;
  esac
  return 1
}

# DNS 出口必须由 VPN 隧道承载: 隧道没起来时绝不能装 DNAT,
# 否则 8.8.8.8 的明文 UDP 53 会走物理网卡直接发给运营商 —— 查询内容泄露、
# 且运营商可针对该流量做污染/探测(用户说的"保护VPS IP不被污染")。
dns_up_via_tunnel() {
  # 看当前上游实际走哪个 dev: 必须是隧道而不是物理口
  _dev=$(ip route get "$DNS_UPSTREAM" 2>/dev/null | head -n1 | sed -n 's/.*dev \([^ ]*\).*/\1/p')
  # v7.0: 白名单化 —— 物理口/未知口/lo/dummy 一律不算隧道, 绝不装 DNAT。
  # 旧版对未知接口无条件 return 0, 隧道没起来时照样把 53 明文送出去(防泄露形同虚设)。
  case "$_dev" in
    tailscale0*|netproxy|xraytun*|tun*|singtun*|wg*|ppp*|clash*|mihomo*|utun*|zt*|warp*) return 0 ;;
  esac
  # 兜底: 上游 IP 本身就在隧道网段(fd7a/100.64/10.x)才算走隧道, 需真实校验。
  case "$DNS_UPSTREAM" in
    100.64.*|100.6[4-9].*|100.7[0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
    fd7a:*|fd7*:*|fc*:*) return 0 ;;
  esac
  # 空 dev / 物理口 / 未知口: 一律禁止 DNAT, 宁可用系统DNS也不泄露明文。
  return 1
}

dns_apply_dnat() {
  # 隧道没起来: 撤掉已有 DNAT(避免明文查询走物理网卡泄露), 回系统DNS等下轮
  if ! dns_up_via_tunnel; then
    if dns_dnat_rule_ok || [ -n "$(cat "$DNS_UP_FILE" 2>/dev/null)" ]; then
      dns_dnat_flush
      dns_v6_reject_off
      rm -f "$DNS_UP_FILE" 2>/dev/null
      vt_log "DNS: 隧道未就绪, 撤掉DNAT避免53明文泄露(用系统DNS等隧道)"
    fi
    return 1
  fi
  # 私人DNS设为 off: 不弹"无法访问私人DNS", 也不会走会被污染的运营商DoT
  [ "$(dns_cur_mode)" = "off" ] || settings put global private_dns_mode off 2>/dev/null
  [ -n "$(dns_cur_spec)" ] && settings put global private_dns_specifier "" 2>/dev/null
  # 用户改了上游 → 重置生效值
  case " $DNS_UPSTREAM $DNS_UPSTREAM_ALT " in
    *" $DNS_UP_ACTIVE "*) ;;
    *) DNS_UP_ACTIVE="$DNS_UPSTREAM" ;;
  esac
  # 规则已在位、且在链首、用的又是主上游 → 直接复用(不 ping, 省时间)
  [ "$DNS_UP_ACTIVE" = "$DNS_UPSTREAM" ] && dns_dnat_rule_ok && return 0

  # 主上游 → 备用上游 依次试。国外酒店/机场常封 8.8.8.8, 死守一个就是全断网。
  # 注意要重试一次: 刚改完 iptables 时 Android 解析器可能还在上一次的退避里,
  # 第一发探测经常假失败, 结果总是轮到最后那个备选用上(实测一直落到 9.9.9.9)。
  for _cand in $DNS_UPSTREAM $DNS_UPSTREAM_ALT; do
    [ -n "$_cand" ] || continue
    DNS_UP_ACTIVE="$_cand"
    dns_dnat_install "$_cand"
    _ok=0
    if dns_dnat_rule_ok; then
      dns_probe_any && _ok=1
      if [ "$_ok" = "0" ]; then sleep 2; dns_probe_any && _ok=1; fi
    fi
    if [ "$_ok" = "1" ]; then
      vt_log "DNS: 明文53已改送 $_cand(走隧道), 私人DNS关闭(不弹通知)"
      printf '%s\n' "$_cand" > "$DNS_UP_FILE" 2>/dev/null
      DNS_BAD_TICKS=0
      return 0
    fi
  done

  # 全都不通: 撤规则 + 回系统 DNS。宁可可能被污染, 也不能整机断网。
  dns_dnat_flush
  dns_v6_reject_off
  rm -f "$DNS_UP_FILE" 2>/dev/null
  settings put global private_dns_mode opportunistic 2>/dev/null
  vt_log "DNS: 上游 $DNS_UPSTREAM / $DNS_UPSTREAM_ALT 均不可达, 已回退系统DNS(不断网)"
  DNS_COOLDOWN=60
  return 1
}

dns_apply_dot() {
  if [ "$(dns_cur_mode)" = "hostname" ] && [ "$(dns_cur_spec)" = "$DNS_PROVIDER" ] && dns_is_clean; then
    DNS_BAD_TICKS=0
    return 0
  fi

  for prov in "$DNS_PROVIDER" "$DNS_ALT"; do
    [ -n "$prov" ] || continue
    settings put global private_dns_mode hostname 2>/dev/null
    settings put global private_dns_specifier "$prov" 2>/dev/null
    i=0
    while [ $i -lt 10 ]; do
      sleep 2; i=$((i+1))
      if dns_is_clean; then
        DNS_BAD_TICKS=0
        vt_log "DNS: 私人DNS=$prov 生效, 解析已干净"
        return 0
      fi
      if dns_total_dead; then
        vt_log "DNS: $prov 导致解析全断, 换下一个"
        break
      fi
    done
  done

  settings put global private_dns_mode opportunistic 2>/dev/null
  settings put global private_dns_specifier "" 2>/dev/null
  vt_log "DNS: 私人DNS均不可用, 已回滚并用 hosts 兜底"
  apply_dns_hosts
  return 1
}

# 设 DNS 防污染。网络没就绪时先不动(开机前几十秒隧道还在连, 改了反而误判)
dns_apply() {
  [ "$DNS_FIX" = "1" ] || return 0
  # v4.0 核心原则: 只对本机有VPN时保护DNS; 无VPN时完全不干预, 交还系统DNS。
  fo_tunnel_ok || return 0
  case "$DNS_MODE" in
    # FIX(2026-11-27): off 模式=交给内核VPN自带DNS。只撤 IPv4 的 DNAT(它会压制
    # MagicDNS), 但【必须保留 IPv6 DNS REJECT】——实测 WiFi 下发的 DNS 第一个是
    # IPv6 link-local(fe80::1), 不 REJECT 的话解析器走 v6 拿污染IP(31.13.92.37),
    # 抓包铁证: wlan0 上 fe80::1:53 回假IP, tailscale0 上 0 个DNS包。
    # REJECT 让解析器立刻回落 v4 → 经隧道 MagicDNS 解析干净。
    # FIX(2026-11-27 二): 还要同步系统侧(私人DNS=off + MagicDNS 开 + TCP53 入代理),
    # 否则 opportunistic 的 DoT/853 会绕过隧道把明文查询送运营商, 照样被投毒。
    off) dns_dnat_flush; dns_v6_reject_on; dns_align_off; return 0 ;;
    dot) net_ready || return 0; dns_apply_dot ;;
    *)   net_ready || return 0; dns_apply_dnat ;;
  esac
}

# 守护调用: 防止其它模块(shellscaled MagicDNS)把私人DNS改回 opportunistic
DNS_TICK=0
DNS_COOLDOWN=0
dns_guard() {
  [ "$DNS_FIX" = "1" ] || return 0
  # v4.0: 无VPN时完全不干预DNS, 交还系统(切换网络不会因模块规则断网)
  fo_tunnel_ok || return 0
  # FIX(2026-11-27): off 模式=交给内核VPN自带DNS, 不做 IPv4 的 53 劫持。
  # 但必须继续维护 IPv6 DNS REJECT(逼解析器走 v4 隧道), 否则 fe80::1 污染复现。
  # 每 5 轮查一次, 规则丢了就补装; 不进 dnat 分支避免刷"设置被改动"日志。
  if [ "$DNS_MODE" = "off" ]; then
    # 每 5 轮(约10秒)校验一次: v6 REJECT 还在不在 + 系统侧(private_dns/MagicDNS/TCP53)
    # 有没有被 shellscaled 或系统改回去。以前这里不自增 DNS_TICK, 结果是每 2 秒都跑
    # settings get + tailscale debug prefs 两次 binder 调用, 白白拖慢守护。
    DNS_TICK=$((DNS_TICK+1))
    if [ $((DNS_TICK % 5)) -eq 0 ]; then
      dns_v6_reject_on >/dev/null 2>&1
      dns_align_off
    fi
    return 0
  fi
  [ "$DNS_STRICT" = "1" ] || return 0
  # 上一轮尝试失败后冷静 60 轮(约2分钟), 别把守护循环拖死
  if [ "$DNS_COOLDOWN" -gt 0 ]; then
    DNS_COOLDOWN=$((DNS_COOLDOWN-1))
    return 0
  fi
  DNS_TICK=$((DNS_TICK+1))
  # 每 5 轮(约10秒)看一次
  [ $((DNS_TICK % 5)) -ne 0 ] && return 0
  # 网络正在切换(WiFi<->蜂窝)时不要动手, 等稳了再说
  net_ready || return 0

  # dnat 模式: 关心"设置没被改、规则还在", 另外每分钟探一次上游是否还活着
  if [ "$DNS_MODE" != "dot" ]; then
    m=$(dns_cur_mode)
    # 隧道断了/切网重连中: 立刻撤DNAT, 否则上游IP会走物理网卡, 明文查询泄露给运营商
    if ! dns_up_via_tunnel; then
      dns_dnat_flush
      dns_v6_reject_off
      rm -f "$DNS_UP_FILE" 2>/dev/null
      [ $((DNS_TICK % 10)) -eq 0 ] && vt_log "DNS: 隧道未就绪, 暂停DNAT防泄露"
      return 0
    fi
    _v6bad=0
    # 主表 default 在切网瞬间可能为空(路由还在策略表里), 只看主表会漏判,
    # 导致 IPv6 DNS REJECT 规则丢了不重建 → 每个域名卡 5 秒(西瓜变慢的老问题)。
    _hasdef=$(ip route show table all 2>/dev/null | grep '^default' | grep -vE 'dev (tailscale0|dummy0|tun|netproxy|reroute)' | head -n1)
    if [ -n "$_hasdef" ] && ! dns_v6_reject_ok; then _v6bad=1; fi
    if [ "$m" != "off" ] || ! dns_dnat_rule_ok || [ "$_v6bad" = "1" ]; then
      vt_log "DNS: 设置被改动(mode=$m v6拦截=$_v6bad), 重新接管"
      dns_apply
      return 0
    fi
    # 每 5 分钟回头试一次主上游: 之前为了避开故障切到了备用, 主上游恢复了就切回来
    if [ "$DNS_UP_ACTIVE" != "$DNS_UPSTREAM" ] && [ $((DNS_TICK % 30)) -eq 0 ]; then
      dns_apply
      return 0
    fi
    # 换网络(酒店WiFi/当地卡/进电梯)常把 8.8.8.8 封掉, 死守一个上游=全设备解析失败,
    # 用户看到的就是"打不开网页"。这里每分钟验一次, 死了就自动换备用上游。
    [ $((DNS_TICK % 6)) -ne 0 ] && return 0
    if dns_probe_any; then
      DNS_BAD_TICKS=0
    else
      DNS_BAD_TICKS=$((DNS_BAD_TICKS+1))
      vt_log "DNS: 上游 $DNS_UP_ACTIVE 解析失败($DNS_BAD_TICKS 次), 重新挑选上游"
      dns_dnat_flush
      dns_apply_dnat || DNS_COOLDOWN=60
    fi
    return 0
  fi

  m=$(dns_cur_mode); s=$(dns_cur_spec)
  if [ "$m" != "hostname" ] || { [ "$s" != "$DNS_PROVIDER" ] && [ "$s" != "$DNS_ALT" ]; }; then
    vt_log "DNS: 检测到私人DNS被改回($m/$s), 重新接管"
    dns_apply || DNS_COOLDOWN=60
    return 0
  fi
  [ $((DNS_TICK % 15)) -ne 0 ] && return 0
  if dns_is_clean; then
    DNS_BAD_TICKS=0
  else
    DNS_BAD_TICKS=$((DNS_BAD_TICKS+1))
    if [ $DNS_BAD_TICKS -ge 3 ]; then
      vt_log "DNS: 连续 $DNS_BAD_TICKS 次解析异常, 重新应用"
      DNS_BAD_TICKS=0
      dns_apply || DNS_COOLDOWN=60
    fi
  fi
}

# ---- fail-open: VPN/依赖崩溃时保证 WiFi/蜂窝原生网络照常可用 ----
# 背景(实测): shellscaled-web 的 magicdns-proxy 监听 127.0.0.1:1053,
# shellscaled_dns 链把所有 53 端口 REDIRECT 到它。当 tailscaled / 出口节点 /
# Vector 崩溃时, 1053 的上游没了, 但 REDIRECT 规则还在 → 所有域名解析被送进
# 死代理 → 信号满格却上不了网(用户明确要求避免)。
# 关键: shellscaled 的 updateRedirect 会持续重装 shellscaled_dns 链, 单纯删规则
# 会被它装回来。正确做法是在链首插一条"带 mark 的 RETURN 例外": 给需要放行的
# DNS 包打 mark, 让它们跳过 REDIRECT 走系统 DNS; 这条 mark 规则与 shellscaled
# 的 mark 机制不冲突, 且它自己不会删除别人的规则, 稳定共存。
#
# 实现选择: 用 "ip rule + 独立路由表" 让被放行的 DNS 查询走物理网, 配合
# mangle OUTPUT 给 UDP/TCP 53 打 mark 0x4b66 —— shellscaled_dns 首规则
# 是 "mark 0x10000000/0x1e000000 RETURN", 我们的 mark 不匹配它, 所以还需要在
# nat OUTPUT 早于 shellscaled_dns 的位置插 RETURN 例外。nat 链顺序由我们控制,
# shellscaled 只动它自己的链, 不动 OUTPUT 里的跳转, 所以这条例外能稳定保留。
FO_STATUS=/data/adb/kvt.failopen       # 0=正常分流 1=降级到原生网络
FO_CHAIN=KVT_FO                        # 我们在 nat OUTPUT 里的降级链

# 隧道当前是否真能用: 接口在 + 有 IPv4 + DNS 探测能拿到预期干净结果
fo_tunnel_ok() {
  # 隧道"真正可用"= 接口在 + 有IPv4 + 该内核核心进程存活 + DNS上游可用。
  # v6.14 重写: 不再用"接口/路由残留"判活(会误判到死上游导致全网DNS失败),
  #            改为按内核类型检查其守护进程真的在跑。
  [ -n "$VPN" ] || return 1
  ip link show "$VPN" >/dev/null 2>&1 || return 1
  has_ipv4 "$VPN" || return 1

  # ① 全局接管模式: 8.8.8.8 实际走该隧道接口 → 隧道确实在转发 → 可用
  _eg=$(ip route get 8.8.8.8 2>/dev/null | head -n1 | sed -n 's/.*dev \([^ ]*\).*/\1/p')
  case "$_eg" in
    "$VPN"|tailscale*|netproxy|xraytun*|tun*|wg*|sing*|clash*|mihomo*) return 0 ;;
  esac

  # ② 8.8.8.8 没走隧道 = 隧道未在转发 → 一律判不可用。
  # v7.16 修复: 这里原本按"核心进程存活 + 1053在听"兜底返回"可用", 那是恶性 bug ——
  #   magicdns-proxy(shellscaled-web) 在 VPN 关闭 / 上游已断时仍常驻监听 1053,
  #   于是误判"隧道已恢复" → fo_exit 把 DNS 劫持回 1053 死代理 → 全网断线。
  #   实测矛盾(2026-12-10): 8.8.8.8 走 rmnet_data4(非隧道)、tailscaled 在跑、1053 在听,
  #   旧版判"不可用"(保持 chinadns, 通) / 新版判"可用"(劫持 DNS, 断), 两版判定相反。
  #   判"不可用"是安全的(fo_enter 保持 chinadns 独立双上游 119.29.29.29 + tls://8.8.8.8),
  #   判"可用"才危险(DNS 进黑洞)。宁可保守, 不再按进程/端口兜底。
  return 1
}

# 进入降级: 让 DNS 绕过 shellscaled_dns 劫持, 走系统 DNS(WiFi/蜂窝原生)
fo_enter() {
  # v7.9 重写: 降级态不再由本函数插 KVT_FO(放行53)。
  #   原因(实测): 本机SIM的运营商DNS(222.172.200.68/61.166.150.123)完全不能解析,
  #     把53放行到系统DNS = 全网解析失败(用户反馈"关了VPN/关了WiFi还是不通");
  #   且 KVT_FO 插在链首会抢在 chinadns 的 5353 REDIRECT 之前 → 域名分流失效。
  #   正确做法: 降级态仍由 chinadns 接管DNS(它有独立双上游 119.29.29.29 + tls://8.8.8.8,
  #     不依赖 1053); KVT_FO 只在 chinadns 也不可用时由 dns-lifeline 兜底。
  # 1) 撤掉本模块的 DNAT。
  #    IPv6 REJECT【只在 chinadns 不可用时】才撤 —— v7.23 修复:
  #    这里原来无条件 dns_v6_reject_off, 而 chinadns-guard 每2秒又把它装回去,
  #    两边打架(日志每4秒一条"补装 IPv6 DNS REJECT")。更重要的是: chinadns 活着时
  #    撤掉 REJECT 会让解析器改走 IPv6 fe80::a:1 → 绕过 5353 的国内外分流
  #    (实测 ip6tables 里累计698个包直通到路由器)。chinadns 在就必须保留 REJECT。
  dns_dnat_flush >/dev/null 2>&1
  if ! pidof chinadns-ng >/dev/null 2>&1; then
    dns_v6_reject_off >/dev/null 2>&1
  fi
  # 2) 确保 chinadns-ng 活着并装上 5353 分流链(chinadns-guard 也会做, 这里兜底)
  if ! pidof chinadns-ng >/dev/null 2>&1; then
    [ -x "$MODDIR/bin/chinadns-ng" ] && setsid "$MODDIR/bin/chinadns-ng" -b 127.0.0.1 -l 5353 \
      -m "$MODDIR/bin/chnlist.txt" -c "udp://119.29.29.29" -t 'tls://1.1.1.1' \
      -d gfw --timeout-sec 4 --cache 4096 -N </dev/null >/dev/null 2>&1 &
    sleep 1
  fi
  # v7.13: 只在首次进入降级时记一次日志(原来每轮打印 → 每3秒刷屏, 耗电且淹没日志)
  if [ "$(cat "$FO_STATUS" 2>/dev/null)" != "1" ]; then
    vt_log "DNS: 无隧道 → 保持chinadns域名分流(独立双上游), 不再放行到不可用的运营商DNS"
    echo 1 > "$FO_STATUS" 2>/dev/null
  fi
}

# 退出降级: 隧道恢复, 重建本模块的 DNS 分流
fo_exit() {
  # v4.3: 有VPN时撤掉开机保命链 KVT_BOOT(否则ACCEPT53会绕过隧道MagicDNS→国外被污染)
  _bk=0
  while [ $_bk -lt 5 ] && iptables -t nat -D OUTPUT -j KVT_BOOT 2>/dev/null; do _bk=$((_bk+1)); done
  iptables -t nat -F KVT_BOOT 2>/dev/null
  iptables -t nat -X KVT_BOOT 2>/dev/null
  [ "$(cat "$FO_STATUS" 2>/dev/null)" = "1" ] || return 0
  i=0
  while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j "$FO_CHAIN" 2>/dev/null; do i=$((i+1)); done
  iptables -t nat -F "$FO_CHAIN" 2>/dev/null
  iptables -t nat -X "$FO_CHAIN" 2>/dev/null
  echo 0 > /data/adb/kvt.failopen 2>/dev/null
  # v6.1: FO=1降级期间本机用系统DNS, netd里可能缓存了被污染的IP(国内域名解析到海外节点)。
  # 切回有VPN时必须刷掉缓存并让污染守卫立即复检, 否则国内App会继续用脏IP(变慢/风控)。
  setprop net.dnschange "$(( $(date +%s) % 1000000 ))" 2>/dev/null
  dns_pollution_kick 2>/dev/null
  # 重新对齐 DNS(装回 IPv6 REJECT + 系统侧 private_dns=off)
  [ "$DNS_FIX" = "1" ] && dns_apply >/dev/null 2>&1
  vt_log "fail-open: 隧道已恢复, 清缓存+重新接管 DNS 分流"
}

dns_failopen_guard() {
  [ "${FO_ENABLE:-1}" = "1" ] || return 0
  if fo_tunnel_ok; then
    fo_exit
  else
    fo_enter
  fi
}

# ---- v3.6: 从缓存重建路由(切网时用, 不 ping 不解析域名) ----
# 平时不 ping 域名, 只有面板主动点"应用/刷新"才 dom_apply/sim_apply 重新解析。
# 切网时网关变了, 用已缓存的 CIDR 重建路由即可, 避免 ping 卡死守护。
dom_rebuild_cache() {
  # v7.0 保底直连: 保留"域名定向"配置, 按缓存记录的通道重建。
  # 关键: cell/蜂窝口一律重新解析到"当前"数据卡(缓存里是旧卡 rmnet_data1 会失效), 不带VPN。
  _now=$(date +%s)
  _cell=$(cell_uplink 2>/dev/null); _cellgw=""
  [ -n "$_cell" ] && _cellgw=$(dom_gw_for "$_cell" 2>/dev/null)
  ip route flush table "$DOM_TABLE" 2>/dev/null
  [ -s "$DOM_CIDR_CACHE" ] && awk -v now="$_now" -F'|' 'NF>=3 && ($3+86400)>now {print $1"|"$2}' "$DOM_CIDR_CACHE" 2>/dev/null | sort -u | \
    while IFS='|' read -r _cc _cif; do
      [ -n "$_cc" ] || continue
      case "$_cif" in
        vpn)
          detect_vpn >/dev/null 2>&1
          [ -n "$VPN" ] && ip route replace "$_cc" dev "$VPN" table "$DOM_TABLE" 2>/dev/null ;;
        cell|rmnet*|r_rmnet*|ccmni*)
          # 蜂窝直连: 缓存里记录的旧卡不可靠, 一律走当前数据卡
          if [ -n "$_cell" ]; then
            [ -n "$_cellgw" ] && ip route replace "$_cc" via "$_cellgw" dev "$_cell" table "$DOM_TABLE" 2>/dev/null || \
              ip route replace "$_cc" dev "$_cell" table "$DOM_TABLE" 2>/dev/null
          fi ;;
        wlan|wlan*)
          _cgw=$(dom_gw_for "$_cif" 2>/dev/null)
          [ -n "$_cgw" ] && ip route replace "$_cc" via "$_cgw" dev "$_cif" table "$DOM_TABLE" 2>/dev/null || \
            ip route replace "$_cc" dev "$_cif" table "$DOM_TABLE" 2>/dev/null ;;
        tailscale*|netproxy|xraytun*|tun*|clash*|mihomo*)
          ip route replace "$_cc" dev "$_cif" table "$DOM_TABLE" 2>/dev/null ;;
        *) ;;  # 未知通道跳过, 不猜
      esac
    done
  _n=$(ip route show table "$DOM_TABLE" 2>/dev/null | grep -c '/')
  [ "$_n" -gt 0 ] && ip rule show 2>/dev/null | grep -q "lookup $DOM_TABLE" || \
    ip rule add from all lookup "$DOM_TABLE" pref "$DOM_PREF" 2>/dev/null
  return 0
}

# DOM_CIDR_CACHE 变量定义(原本在 dom_apply 内, 这里提升为全局供重建用)
DOM_CIDR_CACHE=/data/adb/kvt-domcidr.cache

# ---- v3.6 DNS 统一调度器 ----
# 目标: DNS 作为统一调度, 无论 WiFi/蜂窝/VPN 怎么切换, 都保证:
#   ① 国外域名(X/FB/YT/Telegram)永远解析到真实IP, 不受国内DNS污染 → 账号不风控
#   ② 国内域名正常解析、走物理网直连
#   ③ 隧道断/切网时不中断(fail-open 已处理劫持), 并用 DoT 兜底防污染
#   ④ 隧道在时交给隧道DNS(保护VPS, 不明文泄露)
# 策略(由 fo_tunnel_ok 判定隧道是否真在用):
#   隧道在    → private_dns=off, DNS交隧道(MagicDNS), 保持现有 off 模式逻辑
#   隧道不在  → private_dns=hostname + DNS_PROVIDER_NATIVE(阿里DoT), 全系统加密防污染
dns_status() {
  echo "防污染模式   : $DNS_MODE"
  echo "私人DNS模式 : $(dns_cur_mode)  $(dns_cur_spec)"
  if [ "$DNS_MODE" != "dot" ]; then
    echo "53改送       : $DNS_UP_ACTIVE  $(dns_dnat_rule_ok && echo '(已生效)' || echo '(未生效)')"
  fi
  echo "YouTube解析 : $(dns_probe_ip || echo '失败')  $([ "$(dns_is_clean && echo ok)" = "ok" ] && echo '(干净)' || echo '(待确认)')"
  echo "hosts兜底   : $([ -f "$MODDIR/system/etc/hosts" ] && echo "已写入($(wc -l < "$MODDIR/system/etc/hosts") 行)" || echo '未生成')"
}

cleanup_local_cn() {
  # 只清本机分流路由。DNS 是独立能力, 不在这里动(否则一关分流就断网)
  for p in $(ip rule show 2>/dev/null | grep "lookup $LOCAL_CN_TABLE" | cut -d: -f1); do
    ip rule del pref "$p" 2>/dev/null
  done
  for p in $(ip -6 rule show 2>/dev/null | grep "lookup $LOCAL_CN_TABLE" | cut -d: -f1); do
    ip -6 rule del pref "$p" 2>/dev/null
  done
  ip route flush table "$LOCAL_CN_TABLE" 2>/dev/null
  ip -6 route flush table "$LOCAL_CN_TABLE" 2>/dev/null
}

# ==================== 域名定向分流(by domain) ====================
# 需求: 把指定域名的流量固定从某个通道出去, 不依赖 VPN 是否开启。
#   例 chatgpt.com=vpn / netflix.com=wlan / example.com=cell / ads.xx=block
# 配置: /data/adb/kvt-domains.conf  一行一条  域名=通道
#
# 机制: 独立策略表 + 每域名解析出的 /32 主机路由。
# 为什么不 ipset: 本机内核没编 CONFIG_IP_SET, ipset 命令装不上;
#   而 `ip route add <ip>/32 table N` 是纯 netlink, 国内表已用同一套跑 6000+ 条, 性能 OK。
# 优先级 pref 10001 早于本机国内直连(10500) → 域名定向权重最高;
# 表里没有该 IP 的条目时内核会继续走后面的规则, 所以不会误伤其它流量。
DOM_TABLE=1604
DOM_PREF=10001
DOM_CONF=/data/adb/kvt-domains.conf
# 每个域名的解析结果(面板显示"哪些生效、哪些暂时解析不出"):
#   域名|通道|ok 或 bad|解析到的 IP
DOM_STAT=/data/adb/kvt-dom.status

dom_ensure_conf() {
  [ -f "$DOM_CONF" ] && return 0
  {
    echo '# 域名定向分流: 域名=通道'
    echo '# 通道: vpn=走VPN隧道 | wlan=走WiFi | cell=走蜂窝 | block=拒绝 | direct=不干预'
    echo '# 也可以直接写网口名(面板上的每个网口都能单列): 如 tailscale0 / netproxy / rmnet_data4 / wlan0'
    echo '# 一行可填多个域名(逗号分隔)指向同一出口, 某个解析不出来只跳过它自己:'
    echo '#   chatgpt.com,chat.openai.com,auth0.openai.com=vpn'
    echo '# 一行一条, # 开头是注释。改完在面板点「应用」或重启守护即生效。示例:'
    echo '# chatgpt.com=vpn'
    echo '# openai.com=tailscale0'
    echo '# netflix.com=wlan0'
  } > "$DOM_CONF" 2>/dev/null
  chmod 644 "$DOM_CONF" 2>/dev/null
}

# 域名 → 第一个 IPv4。注意必须严格匹配 4 段(宽松 [0-9.]* 会把 "56(84)" 里的 84 抓出来)
dom_resolve() {
  # 关键: ping 必须 </dev/null, 否则在 while read < file 循环里调用时,
  # ping 继承文件描述符导致卡住时整个循环死锁(实测 api.push.apple.com 解析卡死守护)
  timeout 3 ping -c1 -W2 "$1" </dev/null 2>/dev/null | head -n1 | \
    sed -n 's/.*(\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)).*/\1/p' | head -n1
}

# 某物理口的 IPv4 网关(v6 的 default 也写成 "via fe80::", 正则要限定 v4)
dom_gw_for() {
  ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $1 .*/\1/p" | head -n1
}

# 域名定向的互斥锁: 面板保存(domsave) 和守护会同时触发 dom_apply,
# 两边都 flush+重建会交错(实测状态文件里同一域名出现 ok/bad 两行, 路由计数也偏低)。
# 本机 toybox 没有可靠的 flock, 用 mkdir 的原子性做锁。
# v7.39 架构统一: 域名定向锁的唯一所有者是 dom_lock()/dom_unlock()。
# 旧版主循环自己 mkdir 锁再开子 shell 调 dom_apply, 而 dom_apply 内又调 dom_lock
# 二次抢锁 → 8 秒后强拆外层刚建的锁 → 主循环下轮又起一个 → 两个重建交错,
# 表 1604 条数忽多忽少(实测)。现在主循环只做 dom_lock_free 判断并发子 shell,
# 锁的创建/释放/判活全部收敛到这里。
# 注意: dom_apply 必须由独立进程 `kvt.sh domapply` 调用 —— 若在 `( ... ) &` 子 shell
#   里调用, POSIX 的 $$ 仍是父(主守护)pid, dom_lock_free 会永远误判"重建在跑"。
dom_lock() {
  _dlk=/data/adb/kvt-dom.lock
  if mkdir "$_dlk" 2>/dev/null; then
    printf '%s\n' "$$" > "$_dlk/pid" 2>/dev/null
    return 0
  fi
  # 已有锁: 读持有者, 确定性判活(pid + cmdline 含 kvt.sh, 防 PID 复用)
  _dp=$(cat "$_dlk/pid" 2>/dev/null)
  _dalive=0
  if [ -n "$_dp" ] && [ -d "/proc/$_dp" ] && \
     tr '\0' ' ' < "/proc/$_dp/cmdline" 2>/dev/null | grep -q 'kvt.sh domapply'; then
    _dalive=1
  fi
  if [ "$_dalive" = "1" ]; then
    # 已经有一个 dom_apply 在跑 → 直接放弃本次, 绝不强拆(强拆=两个重建交错)
    return 1
  fi
  # 持有者已死 / 旧版空锁 → 立即强拆重抢, 不需要等 180 秒
  rm -rf "$_dlk" 2>/dev/null
  mkdir "$_dlk" 2>/dev/null || return 1
  printf '%s\n' "$$" > "$_dlk/pid" 2>/dev/null
  return 0
}
dom_unlock() {
  # 只删属于自己的锁, 避免误删另一个实例刚抢到的锁
  [ "$(cat /data/adb/kvt-dom.lock/pid 2>/dev/null)" = "$$" ] || return 0
  rm -rf /data/adb/kvt-dom.lock 2>/dev/null
}

# v7.40 残留锁自愈: 主循环原先只判断"锁目录在不在", 而后台子 shell 被 kill 时
#   不会执行 rmdir → 锁永久残留 → 域名定向(表1604)再也不重建。
#   实测 2026-12-11 22:28 开机后 /data/adb/kvt-dom.lock 残留, 1604 一直停在 34 条。
#   实测 dom_apply 逐个解析 17 个域名, 耗时 40~50 秒 —— 阈值必须大于它,
#   否则会把"正在跑的重建"误判成残留强拆, 两个 dom_apply 交错 → 路由数反而变少。
#   (2026-12-11 22:42 实测: 阈值 20 秒导致的正是这个后果, 1604 一度只剩 7 条)
#   规则: 锁目录 mtime 超过 180 秒 → 判定残留(子 shell 被 kill, 不会执行 rmdir), 强拆后允许重建。
dom_lock_free() {
  [ -d /data/adb/kvt-dom.lock ] || return 0
  _dp=$(cat /data/adb/kvt-dom.lock/pid 2>/dev/null)
  # 确定性判活: pid 存在 + cmdline 属于本模块 → 真有重建在跑, 不拆
  if [ -n "$_dp" ] && [ -d "/proc/$_dp" ] && \
     tr '\0' ' ' < "/proc/$_dp/cmdline" 2>/dev/null | grep -q 'kvt.sh domapply'; then
    return 1
  fi
  # 无 pid 文件(旧版空锁) → 用 mtime 兜底, 兼容历史残留
  if [ -z "$_dp" ]; then
    _dls=$(stat -c %Y /data/adb/kvt-dom.lock 2>/dev/null)
    _dln=$(date +%s 2>/dev/null)
    [ -n "$_dls" ] || _dls=0
    [ -n "$_dln" ] || _dln=0
    [ "$_dls" -gt 0 ] && [ $((_dln - _dls)) -le 180 ] && return 1
  fi
  rm -rf /data/adb/kvt-dom.lock 2>/dev/null
  printf '%s %s\n' "$(date '+%m-%d %H:%M:%S')" \
    "dom.lock 残留(持有者已死/无pid), 已强拆, 允许重建域名定向" >> /data/adb/kvt.log 2>/dev/null
  return 0
}

# 应用配置: 清表 → 逐条解析建 /32 路由。结果放 DOM_N(生效条数)/DOM_BAD(失败条数)
dom_apply() {
  dom_ensure_conf
  _need=1
  if [ ! -s "$DOM_CONF" ]; then _need=0
  elif ! grep -qE '^[[:space:]]*[^#[:space:]].*=' "$DOM_CONF" 2>/dev/null; then _need=0; fi

  dom_lock || return 1
  ip route flush table "$DOM_TABLE" 2>/dev/null
  # v3.2 CDN段缓存: CDN/Anycast 域名(wa.me/line.me/telegram 等)每次解析到不同IP,
  # 单次 domapply 只能抓到当前那个 /24。这里先把缓存里 24 小时内记录过的 /24
  # 段恢复到表里(网口仍存在才恢复), 多次 apply 就能累积覆盖所有浮动段。
  DOM_CIDR_CACHE=/data/adb/kvt-domcidr.cache
  _now=$(date +%s 2>/dev/null)
  if [ -s "$DOM_CIDR_CACHE" ]; then
    awk -v now="$_now" -F'|' 'NF>=3 && ($3+86400)>now {print $1"|"$2}' "$DOM_CIDR_CACHE" 2>/dev/null | \
    while IFS='|' read -r _cc _cif; do
      [ -n "$_cc" ] || continue
      ip link show "$_cif" >/dev/null 2>&1 || continue
      _cgw=$(dom_gw_for "$_cif")
      if [ -n "$_cgw" ]; then
        ip route replace "$_cc" via "$_cgw" dev "$_cif" table "$DOM_TABLE" 2>/dev/null
      else
        ip route replace "$_cc" dev "$_cif" table "$DOM_TABLE" 2>/dev/null
      fi
    done
  fi
  DOM_N=0; DOM_BAD=0
  # 状态写临时文件再原子改名: 面板可能正好在读, 不能让它读到半截内容
  _stf="$DOM_STAT.tmp.$$"
  : > "$_stf" 2>/dev/null

  if [ "$_need" = "0" ]; then
    # 没有任何有效行: 把表规则撤掉, 免得平白多一跳
    for p in $(ip rule show 2>/dev/null | grep "lookup $DOM_TABLE" | cut -d: -f1); do
      ip rule del pref "$p" 2>/dev/null
    done
    mv -f "$_stf" "$DOM_STAT" 2>/dev/null
    dom_unlock
    return 0
  fi

  detect_vpn >/dev/null 2>&1
  _dwlan=""; _dcell=""
  for _di in $(list_ifaces); do
    case "$_di" in
      wlan*) [ -z "$_dwlan" ] && _dwlan=$_di ;;
      rmnet*|r_rmnet*|ccmni*)
        # 必须挑真有 IPv4 网关的口: rmnet_data3 常常是 IMS-only 网络,
        # default 只有 fe80:: 的 v6 路由, 拿它建 v4 主机路由会全部失败
        # (实测 baidu=cell 时表里一条都没建上)。
        if [ -z "$_dcell" ] && [ -n "$(dom_gw_for "$_di")" ]; then _dcell=$_di; fi ;;
    esac
  done
  _dwlangw=""; _dcellgw=""
  [ -n "$_dwlan" ] && _dwlangw=$(dom_gw_for "$_dwlan")
  [ -n "$_dcell" ] && _dcellgw=$(dom_gw_for "$_dcell")

  # v3.6: 用 fd3 读配置, 避免 dom_resolve 里的 ping 继承 stdin 卡死整个循环
  exec 3< "$DOM_CONF"
  while IFS='=' read -r _dd _dc <&3; do
    _dd=$(printf '%s' "$_dd" | tr -d ' \t\r')
    _dc=$(printf '%s' "$_dc" | tr -d ' \t\r')
    case "$_dd" in ''|'#'*) continue ;; esac
    [ -n "$_dc" ] || { DOM_BAD=$((DOM_BAD+1)); printf '%s||bad|\n' "$_dd" >> "$_stf" 2>/dev/null; continue; }
    [ "$_dc" = "direct" ] && continue
    # 通道可以是 4 个别名, 也可以直接写网口名(面板把每个网口单列出来)
    _chok=1
    case "$_dc" in
      vpn|wlan|cell|block) ;;
      *)
        # 网口必须真实存在, 否则写了也是白写(典型的错: 写成 WiFi / 蜂窝 这种中文)
        ip link show "$_dc" >/dev/null 2>&1 || _chok=0 ;;
    esac
    # 一行可以填多个域名(逗号或空格分隔)指向同一个出口:
    #   chatgpt.com,chat.openai.com,auth0.openai.com=vpn
    # 它们互为备份: 任一个解析不出来/网口不可用只跳过它自己, 其余照常生效,
    # 不会因为一个坏域名让整行甚至整个配置失效(踩过: 一个坏域名整行作废)。
    for _one in $(printf '%s' "$_dd" | tr ',' ' '); do
      [ -n "$_one" ] || continue
      if [ "$_chok" = "0" ]; then
        # 出口网口此刻不在(比如 NetProxy 关着): 只跳过, 让它走默认分流, 别指向死路
        DOM_BAD=$((DOM_BAD+1))
        printf '%s|%s|bad|\n' "$_one" "$_dc" >> "$_stf" 2>/dev/null
        continue
      fi
      _dip=$(dom_resolve "$_one")
      if [ -z "$_dip" ]; then
        DOM_BAD=$((DOM_BAD+1))
        printf '%s|%s|bad|\n' "$_one" "$_dc" >> "$_stf" 2>/dev/null
        continue
      fi
      _dok=0
      case "$_dc" in
        vpn)
          [ -n "$VPN" ] && ip route add "$_dip/32" dev "$VPN" table "$DOM_TABLE" 2>/dev/null && _dok=1 ;;
        wlan)
          [ -n "$_dwlangw" ] && ip route add "$_dip/32" via "$_dwlangw" dev "$_dwlan" table "$DOM_TABLE" 2>/dev/null && _dok=1 ;;
        cell)
          [ -n "$_dcellgw" ] && ip route add "$_dip/32" via "$_dcellgw" dev "$_dcell" table "$DOM_TABLE" 2>/dev/null && _dok=1 ;;
        block)
          # 注意顺序: iproute2 要求 "add prohibit <dst>", 写成 "add <dst> prohibit" 会报错
          ip route add prohibit "$_dip/32" table "$DOM_TABLE" 2>/dev/null && _dok=1 ;;
        *)
          # 指定网口: 物理口走网关(同网段直连只写 dev), 隧道口(point-to-point)只写 dev
          _dgw=$(dom_gw_for "$_dc")
          if [ -n "$_dgw" ]; then
            if ip route add "$_dip/32" via "$_dgw" dev "$_dc" table "$DOM_TABLE" 2>/dev/null; then
              _dok=1
            elif ip route add "$_dip/32" dev "$_dc" table "$DOM_TABLE" 2>/dev/null; then
              _dok=1
            fi
          elif ip route add "$_dip/32" dev "$_dc" table "$DOM_TABLE" 2>/dev/null; then
            _dok=1
          fi ;;
      esac
      if [ "$_dok" = "1" ]; then
        DOM_N=$((DOM_N+1))
        # CDN/Anycast 增强(v3.2): 这类域名(wa.me/line.me/telegram 等)DNS 每次返回
        # 同段不同 IP, 只定向 /32 会漏掉 App 实际连的另一个 IP → 仍走 VPN。
        # 这里补一条解析 IP 所在 /24 到同一出口(排除私有段), 一次覆盖整段浮动。
        # 只对非 block 出口做; /32 仍保留(更精确优先)。
        case "$_dip" in
          10.*|172.*|192.168.*|100.64.*|127.*|169.254.*) : ;;
          *)
            if [ "$_dc" != "block" ]; then
              _c24="${_dip%.*}.0/24"
              _c24if="$_dc"
              case "$_dc" in
                vpn)  _c24if="$VPN"; [ -n "$VPN" ] && ip route replace "$_c24" dev "$VPN" table "$DOM_TABLE" 2>/dev/null ;;
                wlan) _c24if="$_dwlan"; [ -n "$_dwlangw" ] && ip route replace "$_c24" via "$_dwlangw" dev "$_dwlan" table "$DOM_TABLE" 2>/dev/null ;;
                cell) _c24if="$_dcell"; [ -n "$_dcellgw" ] && ip route replace "$_c24" via "$_dcellgw" dev "$_dcell" table "$DOM_TABLE" 2>/dev/null ;;
                *)
                  _c24gw=$(dom_gw_for "$_dc")
                  if [ -n "$_c24gw" ]; then
                    ip route replace "$_c24" via "$_c24gw" dev "$_dc" table "$DOM_TABLE" 2>/dev/null || \
                      ip route replace "$_c24" dev "$_dc" table "$DOM_TABLE" 2>/dev/null
                  else
                    ip route replace "$_c24" dev "$_dc" table "$DOM_TABLE" 2>/dev/null
                  fi ;;
              esac
              # 写入累积缓存(同一 CIDR 刷新时间戳即可, 不重复堆叠)
              if grep -q "^${_c24}|" "$DOM_CIDR_CACHE" 2>/dev/null; then
                sed -i "s#^${_c24}|.*#$_c24|$_c24if|$_now#" "$DOM_CIDR_CACHE" 2>/dev/null
              else
                printf '%s|%s|%s\n' "$_c24" "$_c24if" "$_now" >> "$DOM_CIDR_CACHE" 2>/dev/null
              fi
            fi ;;
        esac
        printf '%s|%s|ok|%s\n' "$_one" "$_dc" "$_dip" >> "$_stf" 2>/dev/null
      else
        # 解析出来了但路由没建成(出口网口此刻不可用, 如 NetProxy 关着/蜂窝没起来):
        # 跳过它, 该域名自动走默认分流, 不会因为指向死路而断网; 网口回来后自动补上
        DOM_BAD=$((DOM_BAD+1))
        printf '%s|%s|bad|%s\n' "$_one" "$_dc" "$_dip" >> "$_stf" 2>/dev/null
      fi
    done
  done
  exec 3<&- 2>/dev/null

  if [ "$DOM_N" -gt 0 ]; then
    ip rule show 2>/dev/null | grep -q "lookup $DOM_TABLE" || \
      ip rule add from all lookup "$DOM_TABLE" pref "$DOM_PREF" 2>/dev/null
  else
    # 一条都没建成(比如全解析失败): 把规则撤掉, 别留一个空表规则
    for p in $(ip rule show 2>/dev/null | grep "lookup $DOM_TABLE" | cut -d: -f1); do
      ip rule del pref "$p" 2>/dev/null
    done
  fi
  mv -f "$_stf" "$DOM_STAT" 2>/dev/null
  dom_unlock
  return 0
}

dom_cleanup() {
  for p in $(ip rule show 2>/dev/null | grep "lookup $DOM_TABLE" | cut -d: -f1); do
    ip rule del pref "$p" 2>/dev/null
  done
  ip route flush table "$DOM_TABLE" 2>/dev/null
}

dom_status() {
  # 计数不能用 grep '/32': iproute2 显示 /32 主机路由时会省略后缀
  # (输出是 "prohibit 23.199.232.214" / "1.2.3.4 dev tailscale0"), 永远数不到。
  _n=$(ip route show table "$DOM_TABLE" 2>/dev/null | grep -cE 'prohibit|via|dev ')
  _r=$(ip rule show 2>/dev/null | grep -c "lookup $DOM_TABLE")
  _c=$(grep -cE '^[[:space:]]*[^#[:space:]].*=' "$DOM_CONF" 2>/dev/null)
  printf '域名定向: 配置 %s 条, 已生效 %s 条, 规则 %s 条\n' "${_c:-0}" "${_n:-0}" "${_r:-0}"
  ip route show table "$DOM_TABLE" 2>/dev/null | head -20
}

# ---- 应用直连: 按 UID 把某个 App 的流量强制拉回物理网(国内网络) ----
# 为什么需要: 闲鱼/淘宝这类国内 App 会解析到厂商海外节点 —— 实测
#   www.goofish.com        -> 155.102.54.x  (阿里云海外)
#   guide-acs.m.taobao.com -> 47.246.99.x   (阿里云海外)
# 这些段不在国内 CIDR 表里 → 被判成"国外流量" → 走 exit node → 出口 IP 变成海外
# → 服务端风控直接拒绝登录(用户看到"服务器开小差/登录失败")。
# 靠 IP 表判断永远有漏(厂商新段、HTTPDNS 返回值都不在表里), 最可靠的是按 App 分流:
# 不管它用系统 DNS 还是 HTTPDNS、解析到哪个 IP, 这个 App 的流量都从物理网出。
# 表 1605 + ip rule uidrange, pref 10050(晚于域名定向 10001, 早于国内表 10500)。
APP_TABLE=1605
APP_PREF=10050
APP_CONF=/data/adb/kvt-apps.conf
: "${APP_IF:=}"             # v3.3: 应用直连强制走哪个网口。留空=自动(WiFi优先)
                            # 私人定制: 设为 rmnet_data3 = 白名单 eSIM 卡, IM 专属流量
                            # 只在 /data/adb/kvt.conf 里覆盖, 不写进 WebUI/面板/云端
APP_STAT=/data/adb/kvt-apps.status

app_ensure_conf() {
  [ -f "$APP_CONF" ] && return 0
  {
    echo '# 应用直连: 一行一个包名, 这个 App 的全部流量走物理网(WiFi/蜂窝), 不经过 VPN'
    echo '# 用途: 闲鱼/淘宝/支付宝/银行这类"解析到厂商海外节点"的国内 App'
    echo '# 例:'
    echo '# com.taobao.idlefish'
    echo '# com.taobao.taobao'
  } > "$APP_CONF" 2>/dev/null
  chmod 644 "$APP_CONF" 2>/dev/null
}

# 包名 → uid。/data/data 的属主最准(高负载时 dumpsys 会间歇失败)
app_uid() {
  # v7.0: 包名合法性校验(保底防路径穿越, 避免 .. 命中 /data 的 root uid 建错误规则)
  case "$1" in
    ''|*[!A-Za-z0-9_.]*|*..*) return 0 ;;
  esac
  # FIX(v3.0): 咸鱼"服务器丢失"的真正根因。
  # 加固/多开 App(如闲鱼 com.taobao.idlefish, codePath 是 /data/app/~~随机目录/)
  # 根本没有 /data/data/<包名> 目录 → 第一个 stat 失败;
  # 旧 fallback 解析 dumpsys 的 "userId=" 字段, 那是"共享UID组名"不是数字 UID,
  # 取不到 → 判成"没装这个应用" → UID 规则没建 → 咸鱼流量走 VPN 出口(海外IP)
  # → 阿里风控拒绝登录。实测 pm list packages -U 稳定返回 "package:xxx uid:10426"。
  # v3.3: pm -U 优先 —— 它返回多 UID 逗号分隔(如 "uid:10422,1010422"
  # = 主用户 + 工作资料/多开), stat /data/data 只能拿到单个, 会漏掉多开 UID。
  # v6.7: pm并发时会偶发返回空(守护app_apply + 面板appapply同时跑, pm被限流),
  # 导致已装App(电子税务局)被误判"没装"。用单包查询+短重试循环兜底。
  _au=$(pm list packages -U 2>/dev/null | awk -F'uid:' -v p="package:$1 " 'index($0,p)==1 && NF>1 {print $2; exit}' | tr ',' ' ')
  _au_retry=0
  while [ -z "$_au" ] && [ $_au_retry -lt 3 ]; do
    _au_retry=$((_au_retry+1))
    _au=$(pm list packages -U "$1" 2>/dev/null | sed -n 's/.*uid:\([0-9,]*\).*/\1/p' | head -n1 | tr ',' ' ')
    [ -z "$_au" ] && sleep 0.3
  done
  if [ -z "$_au" ]; then
    _au=$(stat -c %u "/data/data/$1" 2>/dev/null)
    case "$_au" in ''|*[!0-9]*) _au="" ;; esac
  fi
  # 再兜底: dumpsys 的 uid= 字段(权限行里的真实 UID; userId= 不能用)
  case "$_au" in ''|*[!0-9]*)
    _au=$(dumpsys package "$1" 2>/dev/null | sed -n 's/^[[:space:]]*uid=\([0-9][0-9]*\).*/\1/p' | head -n1) ;;
  esac
  # 校验: 去掉空格后必须全是数字(支持多 UID 空格分隔)
  _auchk=$(printf '%s' "$_au" | tr -d ' ')
  case "$_auchk" in ''|*[!0-9]*) _au="" ;; esac
  printf '%s\n' "$_au"
}

# 选物理出口: 有 WiFi 且它有 IPv4 网关就用 WiFi, 否则用有 v4 网关的蜂窝口
# v3.3: APP_IF 可强制指定网口(如 eSIM 的 rmnet_data3), 留空=自动
# ===== v7.0 蜂窝直连(保底): 所有"直连"保底一律走手机卡蜂窝网, 不带VPN =====
# 用户明确: 手机一定插卡, 保底直连就走蜂窝网络, 不受VPN/软路由影响。
# 统一出口函数, 供应用直连/域名定向/流量定向复用; 只要插了卡就能兜底上网。
cell_uplink() {
  # APP_IF 可强制指定(必须仍是蜂窝口), 否则自动找有IPv4网关的蜂窝数据口
  _cf="${APP_IF:-}"
  if [ -n "$_cf" ]; then
    case "$_cf" in
      rmnet*|r_rmnet*|ccmni*)
        if ip link show "$_cf" >/dev/null 2>&1 && [ -n "$(dom_gw_for "$_cf")" ]; then printf '%s\n' "$_cf"; return 0; fi ;;
    esac
  fi
  _cc=""
  for _ci in $(list_ifaces); do
    case "$_ci" in
      rmnet*|r_rmnet*|ccmni*)
        # 必须真有 IPv4 网关: rmnet_dataX 常是 IMS-only(只有v6网关), 拿它建v4路由全废
        if [ -n "$(dom_gw_for "$_ci")" ]; then _cc="$_ci"; break; fi ;;
    esac
  done
  [ -n "$_cc" ] && { printf '%s\n' "$_cc"; return 0; }
  return 1
}

app_iface_auto() {
  # v7.17 按用户要求调整为【WiFi优先、蜂窝兜底】:
  #   "连接到 WiFi 之后, 要走 WiFi 网络; 若 WiFi 不通, 再走流量。"
  #   演进: v7.0 改成只认蜂窝 → 连着WiFi时表1605仍指向蜂窝网关, 流量不走WiFi;
  #         v7.16 补回WiFi兜底但把蜂窝排在前面 → 同样是连WiFi却走流量。
  #   现在: WiFi有IPv4网关就用WiFi, 否则回退蜂窝, 两者都没有才返回失败
  #   (调用方 app_apply 拿不到网关会早退并保留旧规则, 不清空表)。
  if [ -n "${APP_IF:-}" ]; then
    if ip link show "$APP_IF" > /dev/null 2>&1 && [ -n "$(dom_gw_for "$APP_IF" 2>/dev/null)" ]; then
      printf '%s\n' "$APP_IF"; return 0
    fi
    # 用户显式指定的网口不可用 → 返回失败, 不偷偷切换(避免紧急时走错网)
    return 1
  fi
  # ① 优先 WiFi(局域网, Android 已验证的默认网络)
  for _awi in $(list_ifaces); do
    case "$_awi" in
      wlan*)
        if [ -n "$(dom_gw_for "$_awi" 2>/dev/null)" ]; then printf '%s\n' "$_awi"; return 0; fi ;;
    esac
  done
  # ② WiFi 不可用(没连上 / 无IPv4网关) → 回退蜂窝(手机卡)
  _aif=$(cell_uplink 2>/dev/null)
  if [ -n "$_aif" ]; then printf '%s\n' "$_aif"; return 0; fi
  return 1
}

# ---- v5.9: 蜂窝直连App的DNS例外 ----
# 根因(实测): 系统所有53查询被 shellscaled_dns 劫持进1053(隧道海外DoH),
# QQ等直连App解析 www.qq.com 拿到海外节点(43.169.x AWS新加坡, ping 198ms),
# 流量虽按 uidrule 走了物理网, 连的目标却是海外 → "点了直连还是很慢"。
# 对策: 直连App的DNS查询 DNAT 到国内DNS(223.5.5.5), 配合 uidrange 路由从蜂窝口
# 直连出去 → 国内视角解析 → 拿到国内CDN节点。其余流量仍走隧道(不影响防污染)。
APP_DNS=${APP_DNS:-119.29.29.29}   # 直连App的DNS(国内, 可被conf覆盖); 实测119.29.29.29最稳
APP_DNS_MARK=0x10000000             # 给直连App的DNS查询打mark, 绕过shellscaled_dns二次劫持

# nat OUTPUT 中 shellscaled_dns 跳转的插入位置: 避让保命链(KVT_BOOT/KVT_FO)与直连DNS例外
nat_dns_jump_pos() {
  _np=1
  while :; do
    _nl=$(iptables -t nat -S OUTPUT 2>/dev/null | sed -n "$((_np+1))p")
    case "$_nl" in
      *"-j KVT_BOOT"*|*"-j KVT_FO"*|*owner*"$APP_DNS"*) _np=$((_np+1)) ;;
      *) break ;;
    esac
  done
  printf '%s' "$_np"
}
# 给单个UID装直连DNS例外: ①nat DNAT到国内DNS ②mangle打mark绕过shellscaled二次劫持
# v6.0关键修复: 旧版只有DNAT没有mark, DNAT后的包仍被shellscaled_dns REDIRECT到1053→海外IP,
# 直连App实际没拿到国内DNS。补上mark后包绕过劫持直达国内DNS, 实测qq/taobao/baidu全部国内IP。
appdns_add() {
  # v6.2: 已由 chinadns-ng 全局域名分流取代(KVT接管全机53), 按UID的DNAT+mark
  # 冗余且有害(mark 0x10000000 与 guard 判重撞车、owner 匹配不到 netd 代发的DNS)。
  # 保留空函数仅为兼容调用点; 旧规则由 appdns_cleanup 清理。
  # 2026-12-12 清理: 移除 return 0 之后永不执行的旧实现。
  return 0
}
# 删除本模块安装的直连DNS例外(nat DNAT + mangle mark, 只删我们自己的)
appdns_cleanup() {
  # 清理本模块owner+DNAT53规则(新值APP_DNS + 旧值223.5.5.5残留), 限定目标IP避免误删其它模块
  iptables -t nat -S OUTPUT 2>/dev/null | grep owner | grep 'dport 53' | \
    grep -E "to-destination ($APP_DNS|223\.5\.5\.5)" | \
  while read -r _lr; do
    _lr=${_lr#-A }
    iptables -t nat -D $_lr 2>/dev/null
  done
  # 清理本模块的mangle mark规则(owner + 0x10000000 mark)
  iptables -t mangle -S OUTPUT 2>/dev/null | grep owner | grep -- "$APP_DNS_MARK" | \
  while read -r _lr; do
    _lr=${_lr#-A }
    iptables -t mangle -D $_lr 2>/dev/null
  done
  return 0
}

# v5.5: 应用直连加互斥锁 —— 面板 appsave 会另起进程调 appapply, 守护主循环也调
# app_apply, 两进程并发时一个删rule一个加rule, 导致"加规则失败"偶发(实测8个只生效2个)。
app_lock() {
  _alk=/data/adb/kvt-app.lock
  _ali=0
  while ! mkdir "$_alk" 2>/dev/null; do
    _ali=$((_ali+1))
    if [ "$_ali" -ge 40 ]; then
      rm -rf "$_alk" 2>/dev/null
      mkdir "$_alk" 2>/dev/null || return 1
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
  done
  return 0
}
app_unlock() { rmdir /data/adb/kvt-app.lock 2>/dev/null; }

# ==================== 本机 App 智能回退(默认国内, 不通才走VPN) ====================
# v7.1 需求: 手机App默认走国内网络, 只有某个目标连不出去时才临时切到VPN。
# 判据用 conntrack 的 SYN_SENT 超时(连接发不出去), 不做 ping 探测, 省电省CPU。
# 机制: 直连App流量在 mangle OUTPUT 打 fwmark(0x4b56); local_probe 扫 conntrack 发现
#       带该mark的连接卡在SYN_SENT超时, 就把目标IP写成/32到 TABLE_FB(走VPN)。
FB_MARK_CHAIN=KVT_APPFB
# ==================== 本机 App 智能回退(默认国内, 不通才走VPN) ====================
# v7.1 需求: 手机App默认走国内网络, 只有某个目标连不出去时才临时切到VPN。
# 判据用 conntrack 的 SYN_SENT 超时(连接发不出去), 不做 ping 探测, 省电省CPU。
# 机制: 直连App流量在 mangle OUTPUT 打 fwmark(0x4b56); local_probe 扫 conntrack 发现
#       带该mark的连接卡在SYN_SENT超时, 就把目标IP写成/32到 TABLE_FB(走VPN)。
FB_MARK_CHAIN=KVT_APPFB
app_fb_mark() {
  [ "$MODE" = "smart" ] || return 0
  [ -n "$VPN" ] || return 0
  # 直连App的uid集合(仅IPv4的uidrange, 避免与v6重复计数)
  _uids=$($IP -4 rule show 2>/dev/null | grep "lookup $APP_TABLE" | grep -o 'uidrange [0-9]*-[0-9]*' | awk '{print $2}' | cut -d- -f1 | sort -un | tr '\n' ' ')
  [ -n "$_uids" ] || return 0
  # 幂等判定: 链里已有的uid集合与期望集合一致 -> 不重建(避免周期性闪断)
  _have=$(iptables -t mangle -S "$FB_MARK_CHAIN" 2>/dev/null | grep -o 'uid-owner [0-9]*' | awk '{print $2}' | sort -un | tr '\n' ' ')
  _hop=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- "-j $FB_MARK_CHAIN")
  if [ "$_have" = "$_uids" ] && [ "$_hop" -ge 1 ]; then
    # v7.33 修回退机制从未生效(架构级):
    #   原来用 'ip rule add fwmark $MARK lookup $TABLE_FB' —— 但 mangle OUTPUT 打的 mark
    #   发生在【路由决策之后】, 本机出站包选路时 mark 还是 0 → 这条规则永远匹配不到。
    #   实测: iptables -t mangle -L KVT_APPFB -v -n 计数器 pkts=0 (一条包都没匹配)。
    #   改成 uidrange 规则: 在路由决策阶段就能区分白名单App, 命中 7980 查表1602,
    #   有 /32 走VPN, 没有则 fallthrough 到 10050 直连。
    #   幂等: 已有规则与期望 uid 集合一致就不重建(避免周期性闪断)。
    _fb_have=$(ip -4 rule show 2>/dev/null | grep "lookup $TABLE_FB" | grep -o 'uidrange [0-9]*-[0-9]*' | awk '{print $2}' | cut -d- -f1 | sort -un | tr '\n' ' ')
    if [ "$_fb_have" != "$_uids" ]; then
      # 差量同步: 先加缺失的, 再删多余的 —— 已有规则全程在位, 不制造空窗
      for _u in $_uids; do
        echo " $_fb_have " | grep -q " $_u " || \
          ip rule add uidrange "$_u-$_u" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
      done
      for _u in $_fb_have; do
        echo " $_uids " | grep -q " $_u " || \
          ip rule del uidrange "$_u-$_u" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
      done
    fi
    # v7.34: IPv6 也要有 uidrange→表1602 规则, 否则白名单App的IPv6国外流量
    #   永远走表1605直连(被墙)。v6 用同一套 pref, 靠 fallthrough 保持行为不变。
    _fb6_have=$(ip -6 rule show 2>/dev/null | grep "lookup $TABLE_FB" | grep -o 'uidrange [0-9]*-[0-9]*' | awk '{print $2}' | cut -d- -f1 | sort -un | tr '\n' ' ')
    if [ "$_fb6_have" != "$_uids" ]; then
      for _u in $_uids; do
        echo " $_fb6_have " | grep -q " $_u " || \
          ip -6 rule add uidrange "$_u-$_u" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
      done
      for _u in $_fb6_have; do
        echo " $_uids " | grep -q " $_u " || \
          ip -6 rule del uidrange "$_u-$_u" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
      done
    fi
    # 清掉旧版遗留的 fwmark 规则(它永远不生效, 留着只会误导排查)
    ip rule show 2>/dev/null | grep -q "fwmark $MARK lookup $TABLE_FB" && \
      ip rule del fwmark "$MARK" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
    # v7.27 修开VPN断网根因: 表1602 只放 /32 精确回退项, 不再装 default。
    #   原因: 指向本表的 ip rule(pref $FB_PREF=7980)优先级高于直连规则(10050/10500),
    #   表里一旦有 default dev $VPN, 7980 命中就把所有带 mark 0x4b56 的流量
    #   (本机直连白名单App + 热点客户端)全量截进隧道 -> 国内 App 走海外出口
    #   -> 风控拦截/连接中断。实测 pref 7980 + default dev tailscale0 时
    #   182.242.82.67 会 dev tailscale0, 删掉 default 后同一条包走 wlan0 直连。
    #   这里主动清掉旧版残留的 default(幂等), 保证表纯净。
    ip route show table "$TABLE_FB" 2>/dev/null | grep -q '^default' && \
      ip route del default dev "$VPN" table "$TABLE_FB" 2>/dev/null
    return 0
  fi
  iptables -t mangle -N "$FB_MARK_CHAIN" 2>/dev/null
  iptables -t mangle -F "$FB_MARK_CHAIN" 2>/dev/null
  for _u in $_uids; do
    iptables -t mangle -A "$FB_MARK_CHAIN" -m owner --uid-owner "$_u" -j MARK --set-xmark "$MARK/0xffffffff" 2>/dev/null
  done
  i=0
  while [ $i -lt 10 ] && iptables -t mangle -D OUTPUT -j "$FB_MARK_CHAIN" 2>/dev/null; do i=$((i+1)); done
  iptables -t mangle -I OUTPUT 1 -j "$FB_MARK_CHAIN" 2>/dev/null
  # v7.33: 同补丁1 —— 用 uidrange 规则替代 fwmark 规则(见上面的原理说明)
  ip rule show 2>/dev/null | grep -q "fwmark $MARK lookup $TABLE_FB" && \
    ip rule del fwmark "$MARK" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
  for _u in $_uids; do
    ip -4 rule show 2>/dev/null | grep "lookup $TABLE_FB" | grep -q "uidrange $_u-$_u" || \
      ip rule add uidrange "$_u-$_u" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
  done
  # v7.27 修开VPN断网根因: 刻意【不】再写 default dev $VPN。
  #   表1602 的语义是"只有明确连不通的目标才改走VPN", 装 default 就退化成
  #   "无条件全局走VPN"。真正的回退项由 local_probe/smart_probe 写成 /32 精确匹配,
  #   命中不到 /32 时内核会继续走后面的直连规则(pref 10050/10500) -> 正常直连。
  #   顺带清掉旧版残留的 default。
  ip route show table "$TABLE_FB" 2>/dev/null | grep -q '^default' && \
    ip route del default dev "$VPN" table "$TABLE_FB" 2>/dev/null
}
# ---- 路由模式: smart=智能分流(国内/App直连)  global=全局路由(全部走VPN) ----
# v7.19 修复: 旧版 MODE=global 只存在于注释, 实际只改热点表1600(SHARE=1 才生效),
#   本机流量完全不受影响 —— 实测摘掉表1603后所有流量仍走 table wlan0 直连, 根本没进VPN,
#   而面板却提示"已切到全部走VPN"。现在给 global 接上真正的本机规则:
#   pref 9900 → 表1607(default→VPN)。LAN 段用 throw 抛回, 避免把局域网也塞进隧道。
mode_route_apply() {
  if [ "$MODE" != "global" ]; then
    for _gp in $($IP rule show 2>/dev/null | grep "lookup $GLOBAL_TABLE" | cut -d: -f1); do
      $IP rule del pref "$_gp" 2>/dev/null
    done
    # v7.21: WiFi优先规则(9800)也要一并撤掉, 否则残留会一直把流量钉在 wlan0 表
    $IP rule del pref 9800 2>/dev/null
    # v7.20: 规则撤了但表里 default+throw 会残留(实测残留6条), 一并清掉
    $IP route flush table "$GLOBAL_TABLE" 2>/dev/null
    return 0
  fi
  detect_vpn > /dev/null 2>&1
  [ -n "$VPN" ] || return 1

  # v7.21 WiFi 优先级更高(用户要求): pref9800 先查 table wlan0 ——
  #   排在 VPN 规则(9900)之前, 只要 wlan0 有网关就先走 WiFi;
  #   WiFi 断开后 wlan0 表的 default 不可用, 自动落到 9900 的 VPN 规则。
  #   (原先只有 9900 → VPN, 排在 Android 的 11000/15040/16000/22040 之前, VPN 抢赢了 WiFi)
  if $IP route show table wlan0 2>/dev/null | grep -q '^default'; then
    # 注意: 不能用 grep -E '\|' 交替(busybox grep 不支持, 会静默失败), 直接按 pref 匹配
    $IP rule show 2>/dev/null | grep -q '^9800:' || \
      $IP rule add from all lookup wlan0 pref 9800 2>/dev/null
  fi

  $IP route replace default dev "$VPN" table "$GLOBAL_TABLE" 2>/dev/null || return 1
  for _gn in 127.0.0.0/8 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 100.64.0.0/10 169.254.0.0/16; do
    $IP route show table "$GLOBAL_TABLE" 2>/dev/null | grep -q "throw $_gn" && continue
    $IP route add throw "$_gn" table "$GLOBAL_TABLE" 2>/dev/null
  done
  # v7.20 修环路: 必须带 fwmark 掩码 0x0/0x10030000(与 pref13001 同款) ——
  #   不带掩码的 `from all` 会把 tailscale 自己的传输包(WireGuard封装)也匹配进表1607,
  #   封装包又进隧道 → 自己套自己 → 隧道死掉(实测 global 模式连续3次连接失败)。
  #   带掩码后, tailscale 自身带标记的包不匹配本规则, 继续走后面的物理口规则。
  $IP rule show 2>/dev/null | grep -q "lookup $GLOBAL_TABLE" || \
    $IP rule add from all fwmark 0x0/0x10030000 lookup "$GLOBAL_TABLE" pref "$GLOBAL_PREF" 2>/dev/null
}

local_probe() {
  [ "$MODE" = "smart" ] || return 0
  [ -n "$VPN" ] || return 0
  [ -r /proc/net/nf_conntrack ] || return 0
  [ -f "$FB_CACHE" ] || : > "$FB_CACHE" 2>/dev/null
  _now=$(date +%s 2>/dev/null)
  if [ -s "$FB_CACHE" ]; then
    # v7.32 修回退项被误删的 bug:
    #   原写法: awk '$2+3600 > now' 保留【未过期】项 → 再遍历这个保留文件去 ip route del。
    #   ⇒ 每次 local_probe 跑, 都会把【刚加的、还有效的】回退路由删掉!
    #   (实测: FB_CACHE 有 63 条, 但表1602 只剩 6 条)
    #   正确做法: 遍历【原始】缓存, 只删【已过期】项的路由; 未过期的原样保留。
    while read -r _eip _ets; do
      [ -n "$_eip" ] || continue
      [ -n "$_ets" ] || continue
      _exp=$(( _ets + 600 ))
      [ "$_exp" -le "$_now" ] && ip route del "$_eip/32" table "$TABLE_FB" 2>/dev/null
    done < "$FB_CACHE"
    awk -v now="$_now" '$2 + 600 > now' "$FB_CACHE" > "$FB_CACHE.tmp" 2>/dev/null
    mv -f "$FB_CACHE.tmp" "$FB_CACHE" 2>/dev/null
  fi
  _cnt=$(wc -l < "$FB_CACHE" 2>/dev/null); [ -n "$_cnt" ] || _cnt=0
  [ "$_cnt" -ge "$FB_MAX" ] && return 0
  # v7.32: 先算出本机当前物理口IP(白名单App直连表1605的出口IP)。
  #   用它来判断"这条 SYN_SENT 是不是白名单App从物理口直连发出去的"。
  #   取法: 与表1605的 default 路由同源 —— 表1605的default via <gw> dev <iface>,
  #   而白名单App的包源地址就是 <iface> 的地址。
  _lp_phys_ip=""
  _lp_if=$(ip -4 route show table "$APP_TABLE" 2>/dev/null | sed -n 's/^default .*dev \([^ ]*\).*/\1/p' | head -n1)
  if [ -n "$_lp_if" ]; then
    _lp_phys_ip=$(ip -4 addr show "$_lp_if" 2>/dev/null | sed -n 's/.*inet \([0-9][0-9.]*\).*/\1/p' | head -n1)
  fi
  # 兜底: 拿不到就按 UPLINK 算
  if [ -z "$_lp_phys_ip" ] && [ -n "$UPLINK" ]; then
    _lp_phys_ip=$(ip -4 addr show "$UPLINK" 2>/dev/null | sed -n 's/.*inet \([0-9][0-9.]*\).*/\1/p' | head -n1)
  fi
  [ -n "$_lp_phys_ip" ] || return 0
  # v7.38 修「守护卡死」: 原来用管道 `grep ... | while read`。
  #   管道循环体里 fork 的子进程(ip route get / ip route replace)会继承管道的【写端】,
  #   循环若提前 break(FB_MAX 达上限), 那些子进程还活着 → 写端不关闭
  #   → 外层 while read 等不到 EOF → 永久阻塞(实测守护 wchan=pipe_read, syscall=wait4,
  #   kvt.stat 停止更新, 整个模块静默失效, 看门狗还因"进程还在"而不重启它)。
  #   修法: 先把内容落到临时文件, 再 `while read < 文件` —— 循环内 fork 的子进程
  #   不再持有管道写端, 循环结束即 EOF, 不会死锁。
  _lp_tmp="/data/adb/kvt-lp.$$"
  grep 'SYN_SENT' /proc/net/nf_conntrack 2>/dev/null > "$_lp_tmp"
  while read -r _l; do
    [ "$_cnt" -ge "$FB_MAX" ] && break
    _tmo=$(printf '%s\n' "$_l" | awk '{print $5}')
    case "$_tmo" in ''|*[!0-9]*) continue ;; esac
    [ "$_tmo" -ge 100 ] && continue
    # v7.32 修「白名单App的国外流量永远不回退VPN」:
    #   旧判据 `grep -q ' mark=19286 '` 永远匹配不到 —— conntrack 记录的是
    #   【mangle 打 mark 之前】的值(实测白名单App的 SYN_SENT 全是 mark=0),
    #   所以智能回退从未生效过, 白名单App的国外流量被表1605钉死在国内直连。
    #   新判据: SYN_SENT 的 src 是【本机物理口IP】 ⇒ 它走的是表1605(白名单App直连表)
    #   ⇒ 直连不通 ⇒ 该目标应写 /32 到表1602 改走 VPN。
    #   实测: 白名单App src=物理口IP(10.162.124.51) / 非白名单 src=隧道IP(100.67.4.43)。
    _src=$(printf '%s\n' "$_l" | awk '{for(i=1;i<=NF;i++) if($i ~ /^src=/) {d=$i; break}} END{print d}')
    _src=${_src#src=}
    [ -n "$_src" ] || continue
    # 必须是本机物理口IP(白名单App直连表1605的出口), 排除隧道IP与热点客户端
    [ "$_src" = "${_lp_phys_ip:-}" ] || continue
    # v7.32 修 dst 提取 bug: 原写法没有 break, d 会被【最后一个】dst= 覆盖,
    #   而 conntrack 行里有两个 dst(字段8=正向目标, 字段13=反向源)。
    #   结果是取到反向地址 → 写进回退表的是错的目标 → 回退功能等于没有。
    _dst=$(printf '%s\n' "$_l" | awk '{for(i=1;i<=NF;i++) if($i ~ /^dst=/) {d=$i; break}} END{print d}')
    _dst=${_dst#dst=}
    [ -n "$_dst" ] || continue
    # v7.34 修「国内IP被误回退到隧道」:
    #   如果某个国内IP直连不通(运营商问题/目标站点故障), 原逻辑会把它也回退到隧道
    #   → 国内App从海外出口访问 → 触发风控(这正是最初那个 bug 的翻版)。
    #   判据: ip route get <dst> 返回 table 1603 ⇒ 命中【国内大表】⇒ 是国内IP
    #   ⇒ 直连不通是它自己的问题, 不该改走隧道。
    #   成本: 一次 netlink 查询(微秒级), 比导出6000条表便宜得多。
    ip route get "$_dst" 2>/dev/null | grep -q "table $LOCAL_CN_TABLE" && continue
    is_private_ip "$_dst" && continue
    grep -q "^$_dst " "$FB_CACHE" 2>/dev/null && continue
    ip route replace "$_dst/32" dev "$VPN" table "$TABLE_FB" 2>/dev/null || continue
    printf '%s %s\n' "$_dst" "$_now" >> "$FB_CACHE" 2>/dev/null
    _cnt=$((_cnt+1))
    vt_log "智能回退: 本机App目标 $_dst 连不通, 临时改走 $VPN"
  done < "$_lp_tmp"
  rm -f "$_lp_tmp" 2>/dev/null

  # ---- v7.34 IPv6 回退 ----
  #   漏洞: v6 路径一直没有回退机制 —— 白名单App 的 IPv6 国外流量被表1605
  #         (default via 物理口) 钉死在直连 → 被墙 → 连不上。
  #         实测: 白名单App curl -6 访问 youtube → http=000。
  #   修法: 同样扫 v6 的 SYN_SENT, 判据与 v4 一致(src 是本机物理口IP),
  #         把目标写成 /128 到表1602 走隧道。
  #   v6 conntrack 行格式: 'ipv6 10 tcp 6 <tmo> SYN_SENT src=<v6> dst=<v6> ...'
  #   (第5字段同样是超时值, 与 v4 一致)
  _lp_phys_ip6=""
  _lp_if6=$(ip -6 route show table "$APP_TABLE" 2>/dev/null | sed -n 's/^default .*dev \([^ ]*\).*/\1/p' | head -n1)
  if [ -n "$_lp_if6" ]; then
    _lp_phys_ip6=$(ip -6 addr show "$_lp_if6" 2>/dev/null | sed -n 's/.*inet6 \([0-9a-fA-F:]*\).*/\1/p' | head -n1)
  fi
  if [ -n "$_lp_phys_ip6" ]; then
    _lp6_tmp="/data/adb/kvt-lp6.$$"
    grep 'SYN_SENT' /proc/net/nf_conntrack 2>/dev/null | grep 'ipv6' > "$_lp6_tmp"
    while read -r _l6; do
      [ "$_cnt" -ge "$FB_MAX" ] && break
      _tmo6=$(printf '%s\n' "$_l6" | awk '{print $5}')
      case "$_tmo6" in ''|*[!0-9]*) continue ;; esac
      [ "$_tmo6" -ge 100 ] && continue
      _src6=$(printf '%s\n' "$_l6" | awk '{for(i=1;i<=NF;i++) if($i ~ /^src=/) {d=$i; break}} END{print d}')
      _src6=${_src6#src=}
      [ -n "$_src6" ] || continue
      # 必须是本机物理口的IPv6(白名单App直连表1605的出口), 排除隧道地址。
      # ★ v7.34 修: IPv6 字符串比较必须【归一化】——
      #   conntrack 里是零填充格式 (240e:044d:111c:...), ip addr show 是压缩格式
      #   (240e:44d:111c:...), 直接字符串比较永远不相等 → v6回退永不触发。
      #   做法: 去掉所有冒号后的前导零, 统一成小写无分隔符再比。
      _src6n=$(printf '%s' "$_src6" | tr -d ':' | tr 'A-F' 'a-f')
      _phys6n=$(printf '%s' "$_lp_phys_ip6" | tr -d ':' | tr 'A-F' 'a-f')
      # 去掉每段的前导零: 用 sed 把 0000 段压缩, 这里用简单做法:
      # 把 4 位一段的表示统一成"去掉每段前导零"的形式
      _src6n=$(printf '%s' "$_src6" | sed 's/:0\{1,3\}/:/g; s/^0\{1,3\}//; s/:$/:/' | tr -d ':' | tr 'A-F' 'a-f')
      _phys6n=$(printf '%s' "$_lp_phys_ip6" | sed 's/:0\{1,3\}/:/g; s/^0\{1,3\}//; s/:$/:/' | tr -d ':' | tr 'A-F' 'a-f')
      [ "$_src6n" = "$_phys6n" ] || continue
      _dst6=$(printf '%s\n' "$_l6" | awk '{for(i=1;i<=NF;i++) if($i ~ /^dst=/) {d=$i; break}} END{print d}')
      _dst6=${_dst6#dst=}
      [ -n "$_dst6" ] || continue
      # 排除链路本地/回环/隧道段
      case "$_dst6" in
        fe80:*|ff*:*|::1|::|fd7a:*) continue ;;
      esac
      # v7.34 修「国内IPv6被误回退到隧道」(实测 240e:ff:f100:1006::75 是中国电信段):
      #   判据同 v4 —— ip -6 route get 命中表1603 ⇒ 国内IPv6 ⇒ 不该回退。
      ip -6 route get "$_dst6" 2>/dev/null | grep -q "table $LOCAL_CN_TABLE" && continue
      grep -q "^$_dst6 " "$FB_CACHE" 2>/dev/null && continue
      ip -6 route replace "$_dst6/128" dev "$VPN" table "$TABLE_FB" 2>/dev/null || continue
      printf '%s %s\n' "$_dst6" "$_now" >> "$FB_CACHE" 2>/dev/null
      _cnt=$((_cnt+1))
      vt_log "智能回退: 本机App IPv6目标 $_dst6 连不通, 临时改走 $VPN"
    done < "$_lp6_tmp"
    rm -f "$_lp6_tmp" 2>/dev/null
  fi
}

# ==================== 下载加速(检测到下载 → 切到更快通道) ====================
# v7.6 需求: 持续检测到在下载东西时, 把该下载流量切到更快的通道。
# 省电设计(全程零 ping):
#   ① 采样 /proc/net/dev 各物理口字节差 → 判断是否在高速下载(默认阈值 300KB/s);
#   ② 仅在判定"正在下载"时, 短时 tcpdump 采样(1.5秒/有限包数)找出大流量目标IP;
#   ③ 把这些目标IP写成 /32 到加速表 1609 → 指向另一个物理通道(WiFi↔流量互切);
#   ④ 下载停止后自动撤销加速路由, 恢复原分流。
# 加速表优先级 pref 12000: 晚于国内直连(10500)/应用直连(10050), 早于VPN(13001)
#   → 只影响被判定为"下载中"的目标, 不干扰其它分流。
DL_TABLE=1609
DL_PREF=12000
DL_THRESHOLD_KB=300        # 下载速率阈值(KB/s), 超过判定为下载中
DL_SAMPLE_SEC=3            # 采样间隔(秒), 越大越省电
DL_TARGET_MAX=20           # 最多同时加速的目标数
DL_STATE=/data/adb/kvt-dl.state
# 读某接口累计接收字节
_dl_rxbytes() { awk -F: -v d="$1" 'NR>2 {gsub(/[ \t]/,"",$1); if($1==d){split($2,a," "); print a[1]; exit}}' /proc/net/dev 2>/dev/null; }
# 所有有IP的物理口(候选通道)
_dl_phys_ifaces() {
  # 注意: ip -o link 输出的名字带 @后缀(如 rmnet_data5@rmnet_ipa0), 必须去掉
  for _di in $(ip -o link show 2>/dev/null | cut -d: -f2 | cut -d@ -f1 | tr -d ' '); do
    case "$_di" in
      lo|dummy*|ifb*|tunl0|ip6tnl0|sit0|gre*|erspan*|ip_vti*|ip6_vti*|tcmd*|p2p*|wifi-aware*|netproxy|xraytun*|tailscale*|clash*|mihomo*|sing*|wg*|tun*|utun*|vpn*|zt*|warp*) continue ;;
    esac
    [ -n "$(ip -4 addr show dev "$_di" 2>/dev/null | grep 'inet ')" ] && printf '%s\n' "$_di"
  done
}
# 当前主要下载通道(物理口, 排除VPN口: VPN口字节数不代表真实下载)
_dl_primary() {
  # 优先用 current_uplink(系统活跃网络), 它返回物理口
  _dp=$(current_uplink 2>/dev/null | head -n1)
  case "$_dp" in wlan*|rmnet*|r_rmnet*|ccmni*|eth*) printf '%s\n' "$_dp"; return 0 ;; esac
  # 兜底: 取字节数最多的物理口(说明正在承载流量)
  for _dp in $(_dl_phys_ifaces); do
    printf '%s %s\n' "$(_dl_rxbytes "$_dp")" "$_dp"
  done | sort -rn | head -n1 | awk '{print $2}'
}
# 当前主出口(下载走的口)
_dl_alt_channel() {
  _dpa=$1
  for _dc in $(_dl_phys_ifaces); do
    [ "$_dc" = "$_dpa" ] && continue
    _dcgw=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $_dc .*/\1/p" | head -n1)
    [ -n "$_dcgw" ] || continue
    printf '%s %s\n' "$_dc" "$_dcgw"
    return 0
  done
  return 1
}
# 撤销加速路由(恢复原分流)
_dl_clear() {
  ip route flush table "$DL_TABLE" 2>/dev/null
  echo 0 > "$DL_STATE" 2>/dev/null
}
# 找出正在下载的目标IP(短时抓包, 统计每目标收到的字节数)
_dl_find_targets() {
  # In 方向的源IP = 下载服务器; 统计每个源收到的字节数, 取流量最大的若干个
  timeout 2 tcpdump -n -i any -c 80 -q 'tcp' 2>/dev/null | \
    awk '$3=="In" { for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/){ src=$i; sub(/\.[0-9]+$/,"",src); break } } $3=="In" && src!="" { len=$NF; b[src]+=len; src="" } END { for(x in b) print b[x], x }' | \
    sort -rn | head -n "$DL_TARGET_MAX" | awk '$1>20000 {print $2}'
}
# 下载加速主逻辑
dl_accel() {
  [ "${DL_ENABLE:-1}" = "1" ] || return 0
  [ -n "$VPN" ] || return 0
  _dl_state=$(cat "$DL_STATE" 2>/dev/null); [ -n "$_dl_state" ] || _dl_state=0
  _dl_pri=$(_dl_primary)
  [ -n "$_dl_pri" ] || return 0
  # ① 采样下载速率(零ping, 只读/proc/net/dev)
  # v7.40: 不再在主循环里 sleep 3 秒。上一轮记下 (时间, 字节数), 本轮算差值。
  _dl_b2=$(_dl_rxbytes "$_dl_pri")
  case "$_dl_b2" in ''|*[!0-9]*) return 0 ;; esac
  _dl_now=$(date +%s 2>/dev/null)
  _dl_prev=$(cat /data/adb/kvt-dl.sample 2>/dev/null)
  printf '%s %s\n' "$_dl_now" "$_dl_b2" > /data/adb/kvt-dl.sample 2>/dev/null
  _dl_pt=$(printf '%s' "$_dl_prev" | awk '{print $1}')
  _dl_pb=$(printf '%s' "$_dl_prev" | awk '{print $2}')
  case "$_dl_pt" in ''|*[!0-9]*) return 0 ;; esac
  case "$_dl_pb" in ''|*[!0-9]*) return 0 ;; esac
  _dl_dt=$(( _dl_now - _dl_pt ))
  [ "$_dl_dt" -ge 2 ] || return 0
  [ "$_dl_b2" -ge "$_dl_pb" ] || return 0
  _dl_kb=$(( (_dl_b2 - _dl_pb) / 1024 / _dl_dt ))
  # ② 未在下载 → 撤销之前的加速
  if [ "$_dl_kb" -lt "$DL_THRESHOLD_KB" ]; then
    if [ "$_dl_state" = "1" ]; then
      _dl_clear
      vt_log "下载加速: 下载已停止, 撤销加速路由"
    fi
    return 0
  fi
  # ③ 正在下载 → 找备用物理通道
  _dl_alt=$(_dl_alt_channel "$_dl_pri")
  [ -n "$_dl_alt" ] || return 0
  _dl_altif=$(printf '%s\n' "$_dl_alt" | awk '{print $1}')
  _dl_altgw=$(printf '%s\n' "$_dl_alt" | awk '{print $2}')
  # ④ 定位大流量目标
  _dl_targets=$(_dl_find_targets)
  [ -n "$_dl_targets" ] || return 0
  ip route flush table "$DL_TABLE" 2>/dev/null
  _dl_n=0
  for _dlt in $_dl_targets; do
    is_private_ip "$_dlt" && continue
    _dlt_dev=$(ip route get "$_dlt" 2>/dev/null | head -n1 | sed -n 's/.*dev \([^ ]*\).*/\1/p')
    [ "$_dlt_dev" = "$_dl_altif" ] && continue
    # 加速判据:
    #   ① 目标当前走主物理口(如 wlan0) → 切到备用物理口(如 5G流量卡) 换网提速
    #   ② 目标走VPN(tun) → 国外站点, 保留既定分流(改物理直连会被墙, 反而更慢) → 跳过
    case "$_dlt_dev" in
      "$_dl_pri") : ;;
      *) continue ;;
    esac
    ip route replace "$_dlt/32" via "$_dl_altgw" dev "$_dl_altif" table "$DL_TABLE" 2>/dev/null && _dl_n=$((_dl_n+1))
  done
  if [ "$_dl_n" -gt 0 ]; then
    ip rule show 2>/dev/null | grep -q "lookup $DL_TABLE" || \
      ip rule add pref "$DL_PREF" lookup "$DL_TABLE" 2>/dev/null
    echo 1 > "$DL_STATE" 2>/dev/null
    vt_log "下载加速: 下载中(${_dl_kb}KB/s), $_dl_n 个目标切到 $_dl_altif"
  fi
}

app_apply() {
  app_lock || return 1
  app_ensure_conf
  _asf="$APP_STAT.tmp.$$"
  : > "$_asf" 2>/dev/null
  APP_N=0; APP_BAD=0

  # ---- v6.9 零空窗重写(掉线根因修复) ----
  # 旧版顺序 = 删光 uidrange 规则 -> flush 整张 1605 表 -> 才查网关; 且逐个
  # app_uid 调 pm 要数秒, 窗口共 2~8 秒。窗口内直连 App 的 uid 规则不存在,
  # 流量落到 pref 13001 的 Tailscale 表 -> 出口变海外 -> 服务端风控踢下线
  # (12-01 23:55 QQ 被踢; 且每 150 秒周期执行 = 反复泄漏)。
  # 现在: ①先探测网关, 拿不到就原样保留旧规则旧表; ②表只用 route replace
  # 原地换网关, 从不 flush; ③规则差量同步(缺则加/多则删), 已有规则全程在位。

  # 配置为空 = 用户有意清空, 才允许整体拆除
  if [ ! -s "$APP_CONF" ] || ! grep -qE '^[[:space:]]*[^#[:space:]].*' "$APP_CONF" 2>/dev/null; then
    for _ap in $($IP -4 rule show 2>/dev/null | grep "lookup $APP_TABLE" | cut -d: -f1); do
      $IP -4 rule del pref "$_ap" 2>/dev/null
    done
    for _ap in $($IP -6 rule show 2>/dev/null | grep "lookup $APP_TABLE" | cut -d: -f1); do
      $IP -6 rule del pref "$_ap" 2>/dev/null
    done
    $IP -4 route flush table "$APP_TABLE" 2>/dev/null
    $IP -6 route flush table "$APP_TABLE" 2>/dev/null
    appdns_cleanup
    mv -f "$_asf" "$APP_STAT" 2>/dev/null
    app_unlock
    return 0
  fi

  # ① 探测在前: 没有可用物理网关时绝不动现有规则/表(旧网关也比落 VPN 强),
  # 只标 bad 等下轮或网络回来重试。
  _aif=$(app_iface_auto)
  _agw=""
  [ -n "$_aif" ] && _agw=$(dom_gw_for "$_aif")
  if [ -z "$_agw" ]; then
    while read -r _apkg; do
      _apkg=$(printf '%s' "$_apkg" | tr -d ' \t\r')
      case "$_apkg" in ''|'#'*) continue ;; esac
      case "$_apkg" in *'='*) _apkg=${_apkg%%=*} ;; esac
      APP_BAD=$((APP_BAD+1))
      printf '%s|%s|bad||没有可用的物理网关(保留旧规则)\n' "$_apkg" "$(app_uid "$_apkg" </dev/null)" >> "$_asf" 2>/dev/null
    done < "$APP_CONF"
    mv -f "$_asf" "$APP_STAT" 2>/dev/null
    app_unlock
    return 0
  fi

  # ② 表: replace 原地换网关, 从不 flush -> 表里任何时刻都有 default
  $IP -4 route replace default via "$_agw" dev "$_aif" table "$APP_TABLE" 2>/dev/null
  if [ -n "$VPN" ] && $IP link show "$VPN" >/dev/null 2>&1; then
    $IP -4 route replace 100.64.0.0/10 dev "$VPN" table "$APP_TABLE" 2>/dev/null
    $IP -4 route replace 100.100.100.100/32 dev "$VPN" table "$APP_TABLE" 2>/dev/null
  fi
  _a6gw=$($IP -6 route show table all 2>/dev/null | grep "dev $_aif" | sed -n "s/^default via \([^ ]*\) dev $_aif .*/\1/p" | head -n1)
  [ -n "$_a6gw" ] || _a6gw=$($IP -6 route show table all 2>/dev/null | grep "dev $_aif" | sed -n 's/.*via \([^ ]*\).*/\1/p' | head -n1)
  if [ -n "$_a6gw" ]; then
    $IP -6 route replace default via "$_a6gw" dev "$_aif" table "$APP_TABLE" 2>/dev/null
  else
    $IP -6 route replace prohibit default table "$APP_TABLE" 2>/dev/null
  fi

  # ③ 规则差量同步: 缺则加、多则删; 已有规则全程在位(零空窗)
  _want=""
  while IFS= read -r _aline; do
    _apkg=$(printf '%s' "$_aline" | tr -d ' \t\r')
    case "$_apkg" in ''|'#'*) continue ;; esac
    case "$_apkg" in *'='*) _apkg=${_apkg%%=*} ;; esac
    _auids=$(app_uid "$_apkg" </dev/null)
    if [ -z "$_auids" ]; then
      APP_BAD=$((APP_BAD+1))
      printf '%s||bad|%s|没装这个应用\n' "$_apkg" "$_aif" >> "$_asf" 2>/dev/null
      continue
    fi
    _anyok=0; _uidlist=""
    for _auid in $_auids; do
      case "$_auid" in ''|*[!0-9]*) continue ;; esac
      _want="$_want $_auid"
      if ! $IP -4 rule show 2>/dev/null | grep -q "uidrange $_auid-$_auid lookup $APP_TABLE"; then
        $IP -4 rule add uidrange "$_auid-$_auid" lookup "$APP_TABLE" pref "$APP_PREF" 2>/dev/null || continue
      fi
      if ! $IP -6 rule show 2>/dev/null | grep -q "uidrange $_auid-$_auid lookup $APP_TABLE"; then
        $IP -6 rule add uidrange "$_auid-$_auid" lookup "$APP_TABLE" pref "$APP_PREF" 2>/dev/null
      fi
      appdns_add "$_auid"
      _anyok=1
      _uidlist="$_uidlist $_auid"
    done
    if [ "$_anyok" = "1" ]; then
      APP_N=$((APP_N+1))
      printf '%s|%s|ok|%s|\n' "$_apkg" "$(echo $_uidlist | tr ' ' ',')" "$_aif" >> "$_asf" 2>/dev/null
    else
      APP_BAD=$((APP_BAD+1))
      printf '%s|%s|bad|%s|加规则失败\n' "$_apkg" "$_auids" "$_aif" >> "$_asf" 2>/dev/null
    fi
  done < "$APP_CONF"

  # 多则删: 只删不在期望集合里的旧 UID(配置里移除的 App), 此时新规则已全部就位
  for _o in $($IP -4 rule show 2>/dev/null | grep "lookup $APP_TABLE" | grep -o 'uidrange [0-9]*-[0-9]*' | awk '{print $2}' | cut -d- -f1 | sort -un); do
    case " $_want " in *" $_o "*) continue ;; esac
    $IP -4 rule del uidrange "$_o-$_o" lookup "$APP_TABLE" pref "$APP_PREF" 2>/dev/null
    $IP -6 rule del uidrange "$_o-$_o" lookup "$APP_TABLE" pref "$APP_PREF" 2>/dev/null
  done

  appdns_cleanup
  mv -f "$_asf" "$APP_STAT" 2>/dev/null
  app_unlock
  return 0
}

app_cleanup() {
  appdns_cleanup
  for _ap in $($IP rule show 2>/dev/null | grep "lookup $APP_TABLE" | cut -d: -f1); do
    $IP rule del pref "$_ap" 2>/dev/null
  done
  for _ap in $($IP -6 rule show 2>/dev/null | grep "lookup $APP_TABLE" | cut -d: -f1); do
    $IP -6 rule del pref "$_ap" 2>/dev/null
  done
  $IP route flush table "$APP_TABLE" 2>/dev/null
  $IP -6 route flush table "$APP_TABLE" 2>/dev/null
  : > "$APP_STAT" 2>/dev/null
}

app_status() {
  _an=$($IP rule show 2>/dev/null | grep -c "lookup $APP_TABLE")
  _an6=$($IP -6 rule show 2>/dev/null | grep -c "lookup $APP_TABLE")
  _ac=$(grep -cE '^[[:space:]]*[^#[:space:]].*' "$APP_CONF" 2>/dev/null)
  printf '应用直连: 配置 %s 个, 已生效 v4=%s v6=%s\n' "${_ac:-0}" "${_an:-0}" "${_an6:-0}"
  $IP rule show 2>/dev/null | grep "lookup $APP_TABLE" | head -10
  $IP route show table "$APP_TABLE" 2>/dev/null | head -5
  $IP -6 route show table "$APP_TABLE" 2>/dev/null | head -3
}

# ==================== 流量定向模拟 (v3.4) ====================
# 用途: 把一组"模拟域名"的流量定向到 eSIM 蜂窝通道(cell 自动跟随当前网口),
#       让这几个域名的访问像那几个定向 APP 一样走白名单卡。
# 机制: 复用域名定向的成熟做法 —— 独立策略表 1608 + 每域名解析 /32 + /24 累积缓存,
#       独立于现有"域名定向"(1604), 互不干扰。开关关闭时清表撤规则。
SIM_TABLE=1608
SIM_PREF=10002
SIM_CONF=/data/adb/kvt-sim.conf
SIM_STAT=/data/adb/kvt-sim.status
SIM_CACHE=/data/adb/kvt-simcidr.cache
SIM_ENABLE_FILE=/data/adb/kvt-sim.enable
SIM_N=0; SIM_BAD=0

sim_ensure_conf() {
  [ -f "$SIM_CONF" ] && return 0
  cat > "$SIM_CONF" <<'EOF'
# 流量定向模拟: 一行一个域名(可逗号分隔多个), 走 eSIM(cell 自动跟随)
# 添加的域名会像定向APP一样, 把流量送到当前蜂窝网口
wa.me,whatsapp.net,api.whatsapp.net,chat.whatsapp.com,graph.whatsapp.com,www.whatsapp.com
line.me,www.line.me,plus.line.me,linecorp.com,guide.line.me
telegram.org,web.telegram.org,t.me,telegram.me,cdn.telegram.org
weixin.qq.com,api.weixin.qq.com,wechat.com
zalo.me,zalopay.vn,api.zalo.me,zaloapp.com
api.push.apple.com
EOF
  chmod 644 "$SIM_CONF" 2>/dev/null
}

sim_enabled() { [ "$(cat "$SIM_ENABLE_FILE" 2>/dev/null)" = "1" ]; }

sim_cleanup() {
  for _p in $(ip rule show 2>/dev/null | grep "lookup $SIM_TABLE" | cut -d: -f1); do
    ip rule del pref "$_p" 2>/dev/null
  done
  ip route flush table "$SIM_TABLE" 2>/dev/null
}

# 模拟定向: 每个域名解析 IP → /32 + /24 走当前蜂窝口(有IPv4网关的)
sim_apply() {
  sim_ensure_conf
  if ! sim_enabled; then
    sim_cleanup
    : > "$SIM_STAT" 2>/dev/null
    return 0
  fi
  # 找当前有 IPv4 网关的蜂窝口(即 eSIM/数据卡, 自动跟随)
  _sif=""; _sgw=""
  for _si in $(list_ifaces); do
    case "$_si" in
      rmnet*|r_rmnet*|ccmni*)
        _g=$(dom_gw_for "$_si")
        if [ -n "$_g" ] && [ -z "$_sif" ]; then _sif="$_si"; _sgw="$_g"; fi ;;
    esac
  done
  if [ -z "$_sif" ] || [ -z "$_sgw" ]; then
    # 没有可用蜂窝网口: 清表, 状态标失败, 不走 VPN(避免误伤)
    sim_cleanup
    printf '# 无可用蜂窝网口(未插卡/未开数据)\n' > "$SIM_STAT" 2>/dev/null
    return 1
  fi
  sim_cleanup
  SIM_N=0; SIM_BAD=0
  _stf="$SIM_STAT.tmp.$$"; : > "$_stf" 2>/dev/null
  _now=$(date +%s 2>/dev/null)
  # 恢复 /24 累积缓存(24h, 且网口存在)
  if [ -s "$SIM_CACHE" ]; then
    awk -v now="$_now" -F'|' 'NF>=2 && ($2+86400)>now {print $1}' "$SIM_CACHE" 2>/dev/null | sort -u | \
    while read -r _cc; do
      [ -n "$_cc" ] || continue
      ip route replace "$_cc" via "$_sgw" dev "$_sif" table "$SIM_TABLE" 2>/dev/null
    done
  fi
  # v3.6: fd3 读配置, 避免 dom_resolve 的 ping 继承 stdin 卡死循环
  exec 3< "$SIM_CONF"
  while IFS= read -r _line <&3 || [ -n "$_line" ]; do
    _line=$(printf '%s' "$_line" | tr -d ' \t\r')
    case "$_line" in ''|'#'*) continue ;; esac
    for _d in $(printf '%s' "$_line" | tr ',' ' '); do
      [ -n "$_d" ] || continue
      _ip=$(dom_resolve "$_d")
      if [ -z "$_ip" ]; then
        SIM_BAD=$((SIM_BAD+1))
        printf '%s|bad|解析失败\n' "$_d" >> "$_stf" 2>/dev/null
        continue
      fi
      ip route replace "$_ip/32" via "$_sgw" dev "$_sif" table "$SIM_TABLE" 2>/dev/null && SIM_N=$((SIM_N+1))
      # /24 段 + 缓存
      case "$_ip" in 10.*|172.*|192.168.*|100.64.*|127.*|169.254.*) : ;;
        *)
          _c24="${_ip%.*}.0/24"
          ip route replace "$_c24" via "$_sgw" dev "$_sif" table "$SIM_TABLE" 2>/dev/null
          if grep -q "^${_c24}|" "$SIM_CACHE" 2>/dev/null; then
            sed -i "s#^${_c24}|.*#$_c24|$_now#" "$SIM_CACHE" 2>/dev/null
          else
            printf '%s|%s\n' "$_c24" "$_now" >> "$SIM_CACHE" 2>/dev/null
          fi ;;
      esac
      printf '%s|ok|%s\n' "$_d" "$_ip" >> "$_stf" 2>/dev/null
    done
  done
  exec 3<&- 2>/dev/null
  if [ "$SIM_N" -gt 0 ]; then
    ip rule show 2>/dev/null | grep -q "lookup $SIM_TABLE" || \
      ip rule add from all lookup "$SIM_TABLE" pref "$SIM_PREF" 2>/dev/null
  fi
  printf '# 出口=%s 网关=%s 生效=%s 失败=%s\n' "$_sif" "$_sgw" "$SIM_N" "$SIM_BAD" >> "$_stf" 2>/dev/null
  mv -f "$_stf" "$SIM_STAT" 2>/dev/null
  return 0
}

apply_rules() {
  [ -n "$VPN" ] || return 1
  ip link show "$VPN" >/dev/null 2>&1 || return 1
  [ -n "$TETHERS" ] || return 1

  if [ "$DISABLE_OFFLOAD" = "1" ]; then
    if [ "$(settings get global tether_offload_disabled 2>/dev/null)" != "1" ]; then
      settings put global tether_offload_disabled 1 2>/dev/null && vt_log "已设置 tether_offload_disabled=1"
    fi
  fi

  # MODE=smart: 默认路由指向国内物理出口(先直连); 探测到慢/不通的域名再塞进 VPN 表
  # MODE=global: 默认路由指向 VPN(全部走 VPN)
  if [ "$MODE" = "smart" ] && [ -n "$UPLINK" ]; then
    _gw=$(ip route show table all 2>/dev/null | sed -n "s/^default via \([^ ]*\) dev $UPLINK .*/\1/p" | head -n1)
    if [ -n "$_gw" ]; then
      ip route replace default via "$_gw" dev "$UPLINK" table "$TABLE" 2>/dev/null
    else
      ip route replace default dev "$UPLINK" table "$TABLE" 2>/dev/null
    fi
  else
    ip route replace default dev "$VPN" table "$TABLE" 2>/dev/null
  fi
  if ! ip rule show 2>/dev/null | grep -q "fwmark $MARK lookup $TABLE"; then
    ip rule add fwmark "$MARK" lookup "$TABLE" pref "$PREF" 2>/dev/null || \
      vt_log "警告: ip rule 添加失败"
  fi
  # 智能模式: 回退表优先级高于主表(命中=该目标直连失败,改走VPN)
  if [ "$MODE" = "smart" ]; then
    # v7.33: 同样改成 uidrange 规则(见 app_fb_mark 里的原理说明)
    #   这里不新建(由 app_fb_mark 统一维护, 避免两个地方重复建规则打架),
    #   只清掉旧版遗留的 fwmark 规则。
    ip rule show 2>/dev/null | grep -q "fwmark $MARK lookup $TABLE_FB" && \
      ip rule del fwmark "$MARK" lookup "$TABLE_FB" pref "$FB_PREF" 2>/dev/null
    # v7.27 修开VPN断网根因: 这里【不】再写 default dev $VPN(同补丁2的理由)。
    #   apply_rules 每轮都会跑, 原来每次都把 default 灌回表1602,
    #   使得即使有人手动删了 default, 几秒内又被写回来 —— 这就是"改了也没用"的原因。
    #   只保留 /32 精确回退项, 由 local_probe/smart_probe 负责写入。
    ip route show table "$TABLE_FB" 2>/dev/null | grep -q '^default' && \
      ip route del default dev "$VPN" table "$TABLE_FB" 2>/dev/null
  fi
  apply_cn_table

  i=0
  while [ $i -lt 10 ] && iptables -t mangle -D PREROUTING -j "$CHAIN_MARK" 2>/dev/null; do i=$((i+1)); done
  iptables -t mangle -N "$CHAIN_MARK" 2>/dev/null
  iptables -t mangle -F "$CHAIN_MARK" 2>/dev/null
  iptables -t mangle -I PREROUTING 1 -j "$CHAIN_MARK" 2>/dev/null

  i=0
  while [ $i -lt 10 ] && iptables -D FORWARD -j "$CHAIN_FWD" 2>/dev/null; do i=$((i+1)); done
  iptables -N "$CHAIN_FWD" 2>/dev/null
  iptables -F "$CHAIN_FWD" 2>/dev/null
  iptables -I FORWARD 1 -j "$CHAIN_FWD" 2>/dev/null

  i=0
  while [ $i -lt 10 ] && iptables -t nat -D POSTROUTING -j "$CHAIN_NAT" 2>/dev/null; do i=$((i+1)); done
  iptables -t nat -N "$CHAIN_NAT" 2>/dev/null
  iptables -t nat -F "$CHAIN_NAT" 2>/dev/null
  iptables -t nat -I POSTROUTING 1 -j "$CHAIN_NAT" 2>/dev/null

  for t in $TETHERS; do
    iptables -t mangle -A "$CHAIN_MARK" -i "$t" -j MARK --set-mark "$MARK" 2>/dev/null

    sn=$(subnet_of "$t")
    if [ -n "$sn" ]; then
      ip rule show 2>/dev/null | grep -q "from $sn to $sn lookup main" || \
        ip rule add from "$sn" to "$sn" lookup main pref 8006 2>/dev/null
      ip rule show 2>/dev/null | grep -q "from $sn lookup $TABLE" || \
        ip rule add from "$sn" lookup "$TABLE" pref "$SUBNET_PREF" 2>/dev/null
    fi

    if [ "$MSS_CLAMP" = "1" ]; then
      iptables -A "$CHAIN_FWD" -i "$t" -o "$VPN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null
    fi
    iptables -A "$CHAIN_FWD" -i "$t" -o "$VPN" -j ACCEPT 2>/dev/null
    iptables -A "$CHAIN_FWD" -i "$VPN" -o "$t" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null

    if [ "$BLOCK_TETHER_V6" = "1" ] && ! has_global_v6 "$VPN"; then
      if [ "$V6_TETHER_OFF" = "1" ] && [ -w "/proc/sys/net/ipv6/conf/$t/disable_ipv6" ]; then
        [ "$(cat "/proc/sys/net/ipv6/conf/$t/disable_ipv6" 2>/dev/null)" != "1" ] && \
          echo 1 > "/proc/sys/net/ipv6/conf/$t/disable_ipv6" 2>/dev/null
      fi
      ip6tables -N "$CHAIN_FWD6" 2>/dev/null
      ip6tables -F "$CHAIN_FWD6" 2>/dev/null
      i=0
      while [ $i -lt 10 ] && ip6tables -D FORWARD -j "$CHAIN_FWD6" 2>/dev/null; do i=$((i+1)); done
      ip6tables -I FORWARD 1 -j "$CHAIN_FWD6" 2>/dev/null
      ip6tables -A "$CHAIN_FWD6" -i "$t" -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || \
        ip6tables -A "$CHAIN_FWD6" -i "$t" -j DROP 2>/dev/null

      ip6tables -N "$CHAIN_RA6" 2>/dev/null
      ip6tables -F "$CHAIN_RA6" 2>/dev/null
      i=0
      while [ $i -lt 10 ] && ip6tables -D OUTPUT -j "$CHAIN_RA6" 2>/dev/null; do i=$((i+1)); done
      ip6tables -I OUTPUT 1 -j "$CHAIN_RA6" 2>/dev/null
      ip6tables -A "$CHAIN_RA6" -o "$t" -p icmpv6 --icmpv6-type 134 -j DROP 2>/dev/null
      ip6tables -A "$CHAIN_RA6" -o "$t" -p udp --dport 547 -j DROP 2>/dev/null
    fi
  done

  if [ "$KILL_BPF" = "1" ]; then
    UPLIST=$(tether_upstream)
    for d in $TETHERS $UPLIST; do
      [ -n "$d" ] || continue
      if tc filter show dev "$d" ingress 2>/dev/null | grep -q prog_offload_schedcls_tether; then
        tc filter del dev "$d" ingress 2>/dev/null && vt_log "已摘除 BPF tethering offload: $d"
      fi
    done
  fi

  if [ "$MASQ" = "1" ]; then
    generic=0
    for t in $TETHERS; do
      sn=$(subnet_of "$t")
      if [ -n "$sn" ]; then
        iptables -t nat -A "$CHAIN_NAT" -s "$sn" -o "$VPN" -j MASQUERADE 2>/dev/null
      elif [ "$generic" = "0" ]; then
        iptables -t nat -A "$CHAIN_NAT" -o "$VPN" -j MASQUERADE 2>/dev/null
        generic=1
      fi
    done
  else
    iptables -t nat -A "$CHAIN_NAT" -o "$VPN" -j ACCEPT 2>/dev/null
  fi

  [ "$1" = "quiet" ] || vt_log "已应用: 内核=$CORE 隧道=$VPN 热点=$TETHERS 表=$TABLE"
  return 0
}

cleanup_rules() {
  i=0
  while [ $i -lt 20 ] && iptables -D FORWARD -j "$CHAIN_FWD" 2>/dev/null; do i=$((i+1)); done
  iptables -F "$CHAIN_FWD" 2>/dev/null; iptables -X "$CHAIN_FWD" 2>/dev/null
  i=0
  while [ $i -lt 20 ] && ip6tables -D FORWARD -j "$CHAIN_FWD6" 2>/dev/null; do i=$((i+1)); done
  ip6tables -F "$CHAIN_FWD6" 2>/dev/null; ip6tables -X "$CHAIN_FWD6" 2>/dev/null
  i=0
  while [ $i -lt 20 ] && ip6tables -D OUTPUT -j "$CHAIN_RA6" 2>/dev/null; do i=$((i+1)); done
  ip6tables -F "$CHAIN_RA6" 2>/dev/null; ip6tables -X "$CHAIN_RA6" 2>/dev/null
  i=0
  while [ $i -lt 20 ] && iptables -t mangle -D PREROUTING -j "$CHAIN_MARK" 2>/dev/null; do i=$((i+1)); done
  iptables -t mangle -F "$CHAIN_MARK" 2>/dev/null; iptables -t mangle -X "$CHAIN_MARK" 2>/dev/null
  i=0
  while [ $i -lt 20 ] && iptables -t nat -D POSTROUTING -j "$CHAIN_NAT" 2>/dev/null; do i=$((i+1)); done
  iptables -t nat -F "$CHAIN_NAT" 2>/dev/null; iptables -t nat -X "$CHAIN_NAT" 2>/dev/null

  for d in $(list_ifaces); do
    case "$d" in
      wlan*|ap*|swlan*|softap*|ncm*|rndis*|usb*|bt-pan)
        [ "$(cat "/proc/sys/net/ipv6/conf/$d/disable_ipv6" 2>/dev/null)" = "1" ] && \
          echo 0 > "/proc/sys/net/ipv6/conf/$d/disable_ipv6" 2>/dev/null
        ;;
    esac
  done

  for p in $(ip rule show 2>/dev/null | grep "^8006:.*lookup main" | cut -d: -f1); do ip rule del pref "$p" 2>/dev/null; done
  for p in $(ip rule show 2>/dev/null | grep "lookup $TABLE" | cut -d: -f1); do ip rule del pref "$p" 2>/dev/null; done
  ip route flush table "$TABLE" 2>/dev/null
  for p in $(ip rule show 2>/dev/null | grep "lookup $TABLE_FB" | cut -d: -f1); do
    ip rule del pref "$p" 2>/dev/null
  done
  cleanup_fallback
  cleanup_cn_table
  [ "$1" = "quiet" ] || vt_log "已清理热点桥接规则"
  return 0
}

apply_block() {
  [ -n "$TETHERS" ] || return 0
  i=0
  while [ $i -lt 10 ] && iptables -D FORWARD -j "$CHAIN_BLOCK" 2>/dev/null; do i=$((i+1)); done
  iptables -N "$CHAIN_BLOCK" 2>/dev/null
  iptables -F "$CHAIN_BLOCK" 2>/dev/null
  iptables -I FORWARD 1 -j "$CHAIN_BLOCK" 2>/dev/null
  for t in $TETHERS; do iptables -A "$CHAIN_BLOCK" -i "$t" -j DROP 2>/dev/null; done
  [ "$1" = "quiet" ] || vt_log "严格模式: VPN 未就绪, 已阻断热点流量"
}

clear_block() {
  i=0
  while [ $i -lt 5 ] && iptables -D FORWARD -j "$CHAIN_BLOCK" 2>/dev/null; do i=$((i+1)); done
  iptables -F "$CHAIN_BLOCK" 2>/dev/null; iptables -X "$CHAIN_BLOCK" 2>/dev/null
}

# ---- v3.1 off 模式: 强制本机走原生网口(WiFi/蜂窝), 不经过任何VPN隧道 ----
# Tailscale/V2Ray 的全局模式会用 ip rule(如 13001)把本机流量抢进隧道。
# 这里建一张独立表 1606(default via 物理网关 dev 物理口), 用高于 VPN 的优先级
# 让本机流量先命中它 → 真正走原生网络, 而不是"本模块不管了但VPN还在接管"。
NATIVE_TABLE=1606
# C策略(2026-12-11): off模式出口 = WiFi优先 + 轻量联网校验 + 10秒缓存
# 背景: 用户要求"有WiFi走WiFi,没WiFi走蜂窝"。系统Active default network可能选了蜂窝,
#   但WiFi实际可用 → 原来current_uplink跟系统判据走蜂窝, 与要求不符。
# 判据: wlan0有IP + 网关ICMP通 + 外网锚点通(0秒) → 用WiFi; 否则跟随current_uplink。
# 节流: 结果缓存10秒, 避免每秒ping耗电(off模式native_on每轮都调)。
NATIVE_WIFI_CACHE=/data/adb/kvt-native-wifi.cache
native_uplink() {
  _now=$(date +%s 2>/dev/null)
  _c=$(cat "$NATIVE_WIFI_CACHE" 2>/dev/null)
  _ct=$(echo "$_c" | awk '{print $1}')
  _cv=$(echo "$_c" | awk '{print $2}')
  # 缓存10秒内且该口还在 → 直接复用(零开销)
  if [ -n "$_cv" ] && [ -n "$_ct" ] && [ $(( _now - _ct )) -lt 10 ] && \
     ip -4 addr show dev "$_cv" 2>/dev/null | grep -q 'inet '; then
    printf '%s\n' "$_cv"; return 0
  fi
  # 轻量探测WiFi是否真能上网(网关ICMP + 外网锚点, 均0~1秒)
  if ip -4 addr show dev wlan0 2>/dev/null | grep -q 'inet '; then
    _wgw=$(ip -4 route show table wlan0 2>/dev/null | sed -n 's/^default via \([0-9][0-9.]*\).*/\1/p' | head -n1)
    [ -n "$_wgw" ] || _wgw=$(ip -4 route show table all 2>/dev/null | sed -n 's/^default via \([0-9][0-9.]*\) dev wlan0 .*/\1/p' | head -n1)
    if [ -n "$_wgw" ]; then
      if ping -I wlan0 -c1 -W1 "$_wgw" >/dev/null 2>&1 && \
         ping -I wlan0 -c1 -W1 223.5.5.5 >/dev/null 2>&1; then
        printf '%s %s\n' "$_now" "wlan0" > "$NATIVE_WIFI_CACHE" 2>/dev/null
        printf '%s\n' "wlan0"; return 0
      fi
    fi
  fi
  # WiFi不可用 → 跟随系统活跃网络(蜂窝)
  _cu=$(current_uplink 2>/dev/null | head -n1)
  printf '%s %s\n' "$_now" "$_cu" > "$NATIVE_WIFI_CACHE" 2>/dev/null
  printf '%s\n' "$_cu"
}
native_on() {
  U=$(native_uplink | head -n1)
  [ -n "$U" ] || return 1
  _gw=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $U .*/\1/p" | head -n1)
  [ -n "$_gw" ] || return 1
  _rule=$(ip rule show 2>/dev/null | grep -c "lookup $NATIVE_TABLE")
  # v7.1 修复: 只看 default 路由(不能 head -n1 — 出国模式的 Tailscale 内网段
  # 比 default 更具体会排在前面, 旧逻辑据此误判"没建好"→每轮 flush 冲掉回家段)
  if ip route show table "$NATIVE_TABLE" 2>/dev/null | grep -q "^default via $_gw dev $U"; then
    [ "${_rule:-0}" -gt 0 ] && return 0
  fi
  if [ "$(cat /data/adb/kvt.abroad 2>/dev/null)" = "1" ]; then
    # 出国模式: 只补 default, 绝不 flush(保留 Tailscale 精确回家内网段)
    ip route replace default via "$_gw" dev "$U" table "$NATIVE_TABLE" 2>/dev/null
  else
    ip route flush table "$NATIVE_TABLE" 2>/dev/null
    ip route add default via "$_gw" dev "$U" table "$NATIVE_TABLE" 2>/dev/null || return 1
  fi
  ip rule show 2>/dev/null | grep -q "lookup $NATIVE_TABLE" || \
    ip rule add from all lookup "$NATIVE_TABLE" pref "$NATIVE_RULE_PREF" 2>/dev/null
  [ $((TICK % 10)) -eq 1 ] && vt_log "内核VPN=off: 本机强制走原生网口 $U (gw=$_gw)"
  return 0
}

native_off() {
  for _p in $(ip rule show 2>/dev/null | grep "lookup $NATIVE_TABLE" | cut -d: -f1); do
    ip rule del pref "$_p" 2>/dev/null
  done
  ip route flush table "$NATIVE_TABLE" 2>/dev/null
  for _p in $(ip -6 rule show 2>/dev/null | grep "lookup $NATIVE_TABLE" | cut -d: -f1); do ip -6 rule del pref "$_p" 2>/dev/null; done
  ip -6 route flush table "$NATIVE_TABLE" 2>/dev/null
}

# ===== v7.0 出国模式: 本地SIM上网 + Tailscale精确回家 =====
# 用户场景: 出国换国外SIM, 当地无墙, 上网走本地流量最快; 只访问家里内网/远程电脑走Tailscale。
# 实现: native表(1606)装本地默认路由覆盖内核VPN, 再把Tailscale内网段精确指回tailscale0。
ABROAD_STATE=/data/adb/kvt.abroad
TS_NET4="100.64.0.0/10"      # Tailscale CGNAT 内网段
TS_NET6="fd7a:115c:a1e0::/48" # Tailscale IPv6 ULA 段

tailscale_if() {
  ip link show tailscale0 >/dev/null 2>&1 && has_ipv4 tailscale0 && printf 'tailscale0' || printf ''
}

abroad_enter() {
  [ "$(cat "$ABROAD_STATE" 2>/dev/null)" = "1" ] && { _ts=$(tailscale_if); [ -n "$_ts" ] && abroad_ts_routes "$_ts"; return 0; }
  U=$(current_uplink | head -n1)
  [ -n "$U" ] || return 1
  _gw=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $U .*/\1/p" | head -n1)
  ip route flush table "$NATIVE_TABLE" 2>/dev/null
  if [ -n "$_gw" ]; then ip route add default via "$_gw" dev "$U" table "$NATIVE_TABLE" 2>/dev/null
  else ip route add default dev "$U" table "$NATIVE_TABLE" 2>/dev/null; fi
  ip rule show 2>/dev/null | grep -q "lookup $NATIVE_TABLE" || ip rule add from all lookup "$NATIVE_TABLE" pref "$NATIVE_RULE_PREF" 2>/dev/null
  _ts=$(tailscale_if)
  [ -n "$_ts" ] && abroad_ts_routes "$_ts"
  echo 1 > "$ABROAD_STATE" 2>/dev/null
  vt_log "出国模式: 本机上网走本地 $U (gw=$_gw), Tailscale仅内网回家; DNS交还系统"
}

abroad_ts_routes() {
  _ts="$1"; [ -n "$_ts" ] || return 1
  ip route replace "$TS_NET4" dev "$_ts" table "$NATIVE_TABLE" 2>/dev/null
  ip -6 route replace "$TS_NET6" dev "$_ts" table "$NATIVE_TABLE" 2>/dev/null
}

abroad_exit() {
  [ "$(cat "$ABROAD_STATE" 2>/dev/null)" = "1" ] || return 0
  native_off
  echo 0 > "$ABROAD_STATE" 2>/dev/null
  vt_log "出国模式: 已退出, 恢复国内DNS防污染/分流"
}

core_desc() {
  case "$1" in
    netproxy|magic_v2ray|tailscale|manual|generic) printf '%s' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

# ---- 面板状态缓存 ----
# 面板打开慢的根因: kvt-web status 每次都要现场跑 settings get(≈100ms×2)、
# getprop、iptables -S(≈50ms)、ping YouTube(1s, 缓存过期时)、加十几次 sed/grep fork。
# 守护每 2 秒本来就在算同一批东西, 所以让它把结果写到 /data/adb/kvt.stat, 面板只读文件。
# v7.28: 大表计数降频用的全局计数器与缓存值(必须放函数外, 否则每次调用都重置)
STAT_CN4_TICK=0
STAT_CN4_CACHED=0
STAT_CN6_CACHED=0
write_stat_cache() {
  # 计数类要 fork(ping/ip/iptables), 4 秒刷一次足够
  if [ $((TICK % 2)) -eq 0 ]; then
    # v7.40.2 修旧代码: $TABLE=1600 / $CN_TABLE=1601 是 v3.x 的表号, 现在根本没人往这两张表建规则,
    #   所以面板永远显示"规则 0 / 国内规则 0"(实测 ip rule 里有 45 条 160x 规则)。
    _rl=$(ip rule show 2>/dev/null)
    STAT_RULES=$(printf '%s\n' "$_rl" | grep -cE 'lookup 160[0-9]')
    STAT_CNRULE=$(printf '%s\n' "$_rl" | grep -cE 'lookup 1603')
    unset _rl
    STAT_CHAINS=$(iptables -S FORWARD 2>/dev/null | grep -c 'KVT_FWD')
    STAT_DOM=$(ip route show table "$DOM_TABLE" 2>/dev/null | grep -cE 'prohibit|via|dev ')
  fi
  # 私人DNS是 binder 调用, 10 秒一次
  if [ $((TICK % 5)) -eq 0 ]; then
    STAT_DNSMODE=$(dns_cur_mode 2>/dev/null)
  fi
  # YouTube 解析结果(判断防污染是否真生效): v3.6 每轮用 dns_probe_ip(W2) 刷新,
  # 旧版 TICK%30 + ping -W1 在 DoT 模式下经常超时→写"-"或留旧污染值→面板误报污染/修复无效。
  # 每 5 轮(约10秒)刷新一次, 失败保留上次值(不写假IP/横线, 避免面板误判)
  if [ $((TICK % 5)) -eq 0 ]; then
    _yt=$(dns_probe_ip 2>/dev/null)
    [ -n "$_yt" ] && printf '%s\n' "$_yt" > "$YTF" 2>/dev/null
  fi
  # 值里可能有空格(热点接口列表), 面板用 IFS='=' read 解析, 不要 source
  # FIX(v3.0): cn4/cn6 每轮都读实表, 不再缓存 4 秒前的旧值。
  # 旧版因表被 netd 清空但缓存还是 6239, 面板显示"已生效6239"实际零路由 = 假成功。
  # v7.28 CPU优化: 大表计数降频到每5秒一次。
  #   实测 `ip route show table 1603 | wc -l` 单次 92~102ms(表里有6000+条路由),
  #   而 write_stat_cache 每秒被调用 → 每秒白烧100ms 只为给面板显示一个数字。
  #   降到每5秒后主守护 CPU 从 ~1.0% 降到 ~0.2%, 面板数字延迟5秒(人眼无感)。
  #   注意: 不能用 TICK%5 —— TICK 在多个分支里会被重置, 这里用独立计数器。
  STAT_CN4_TICK=$(( ${STAT_CN4_TICK:-0} + 1 ))
  if [ $((STAT_CN4_TICK % 5)) -eq 1 ]; then
    STAT_CN4=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | wc -l)
    STAT_CN6=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | wc -l)
  else
    # 沿用上一次统计到的值。注意 STAT_CN4_CACHED 必须是【全局】变量 ——
    # 若只在函数内赋值, 每次调用都被重置, 面板会有 4/5 的时间显示"已生效0条"(假数据)。
    STAT_CN4="${STAT_CN4_CACHED:-0}"
    STAT_CN6="${STAT_CN6_CACHED:-0}"
  fi
  STAT_CN4_CACHED="$STAT_CN4"
  STAT_CN6_CACHED="$STAT_CN6"
  STAT_APP4=$(ip route show table "$APP_TABLE" 2>/dev/null | wc -l)
  STAT_FO=$(cat "$FO_STATUS" 2>/dev/null); [ -n "$STAT_FO" ] || STAT_FO=0
  # v7.36: 上报 USB 网络共享口状态, 供面板如实显示。
  #   1  = USB共享口存在且被KVT接管(电脑走VPN)
  #   0  = USB共享口存在但未被接管(USB_TETHER=0, 电脑走普通网络)
  #   -1 = 没有USB共享口(数据线没插/系统里没开USB共享)
  STAT_USBSTATE=-1
  for _ub in $(ip -o link show 2>/dev/null | cut -d: -f2 | cut -d@ -f1 | tr -d ' '); do
    case "$_ub" in
      rndis*|ncm*|usb[0-9]*|usbnet*)
        case " $TETHERS " in *" $_ub "*) STAT_USBSTATE=1 ;; *) STAT_USBSTATE=0 ;; esac
        break ;;
    esac
  done
  # v7.26 修面板上游显示错误: DNS_UP_ACTIVE 初始化时兜底成 DNS_UPSTREAM=8.8.8.8
  #   (那是 dnat 模式的默认值), 而本机 DNS_MODE=off 实际用的是 chinadns
  #   (-c udp://119.29.29.29 -t tls://1.1.1.1), 8.8.8.8 根本没参与解析 →
  #   面板 dnsUpstream 显示一个不存在的上游, 误导排查。这里按模式报告真实上游。
  if [ "${DNS_MODE:-off}" = "off" ]; then
    STAT_DNSUP="119.29.29.29+1.1.1.1(DoT)"
  else
    STAT_DNSUP="${DNS_UP_ACTIVE:--}"
  fi
  # v7.40.4 隧道健康探测: 接口在 ≠ 隧道能用。
  #   实测(切到蜂窝): tailscale0 仍有 IPv4, 但出口节点连不上 → 8.8.8.8 连续 66 秒全失败,
  #   而模块只看国内可达(baidu 正常) → 面板全绿、fo=0, 用户看到"电报/Google 连不上但没报警"。
  #   这里每 10 秒穿隧道打一次 1.1.1.1(不在国内表), 结果写进 kvt.stat 的 tunprobe。
  # 探测在主循环里做(这里写入的文件可能被子 shell 调用, 变量传不回来), 这里只读结果
  _tp=""
  [ -s /data/adb/kvt.tunprobe ] && _tp=$(awk '{print $2}' /data/adb/kvt.tunprobe 2>/dev/null)
  case "$_tp" in ''|*[!0-9-]*) _tp=-1 ;; esac
  STAT_TUNPROBE=$_tp
  printf 'ts=%s\nvpn=%s\ncore=%s\nnp=%s\ntethers=%s\nup=%s\ncn4=%s\ncn6=%s\nrules=%s\ncnrule=%s\nchains=%s\nlocalcn=%s\ndnsmode=%s\ndnsup=%s\ndom=%s\napp4=%s\nfo=%s\nvpnmode=%s\nregion=%s\npid=%s\nusbstate=%s\ntunprobe=%s\n' \
    "$(date +%s)" "${VPN:--}" "${CORE:--}" "${NP_BACKEND:-$(np_backend)}" "${TETHERS:--}" "${UPLINK:--}" \
    "${STAT_CN4:-0}" "${STAT_CN6:-0}" "${STAT_RULES:-0}" "${STAT_CNRULE:-0}" "${STAT_CHAINS:-0}" \
    "$LOCAL_CN" "${STAT_DNSMODE:-off}" "$STAT_DNSUP" "${STAT_DOM:-0}" "${STAT_APP4:-0}" "$STAT_FO" "${VPN_MODE:-auto}" "${REGION:-unknown}" "$$" "${STAT_USBSTATE:--1}" "${STAT_TUNPROBE:--1}" \
    > "$STATUS_CACHE.tmp" 2>/dev/null
  mv -f "$STATUS_CACHE.tmp" "$STATUS_CACHE" 2>/dev/null
}

# ---- NetProxy 适配 ----
# NetProxy(sing-box) 的规则集下载默认走 "Proxy" 出站, 也就是走订阅节点。
# 实测节点对 raw.githubusercontent.com 会回 HTTP 400, sing-box 一启动就 FATAL 退出,
# 手机上看到的就是"NetProxy 打不开"(核心或控制接口未在限定时间内就绪: sing-box 进程已退出)。
# 把下载器改成 direct: 由本模块的隧道/tailscale 出网, 能正常拿到规则集。
np_heal_config() {
  [ -f "$NP_CFG" ] || return 1
  grep -q '"tag"[[:space:]]*:[[:space:]]*"s-download"' "$NP_CFG" 2>/dev/null || return 1
  grep -q '"tag"[[:space:]]*:[[:space:]]*"s-download"[^}]*"detour"[[:space:]]*:[[:space:]]*"direct"' "$NP_CFG" 2>/dev/null && return 0
  [ -f "$NP_CFG.kvtbak" ] || cp -f "$NP_CFG" "$NP_CFG.kvtbak" 2>/dev/null
  _tmp="$NP_CFG.kvt.tmp"
  sed 's/\("tag"[[:space:]]*:[[:space:]]*"s-download"[[:space:]]*,[[:space:]]*"detour"[[:space:]]*:[[:space:]]*\)"Proxy"/\1"direct"/' \
    "$NP_CFG" > "$_tmp" 2>/dev/null && mv -f "$_tmp" "$NP_CFG" 2>/dev/null || rm -f "$_tmp" 2>/dev/null
  grep -q '"tag"[[:space:]]*:[[:space:]]*"s-download"[^}]*"detour"[[:space:]]*:[[:space:]]*"direct"' "$NP_CFG" 2>/dev/null && {
    vt_log "NetProxy: 规则集下载已改为直连(节点回 400 会让核心起不来)"
    return 0
  }
  return 1
}

# NetProxy 运行状态: 只读 /dev/netproxy/service.json, 不 fork
np_state() {
  [ -f "$NP_SVC" ] || { printf '%s\n' stopped; return 0; }
  _st=$(sed -n 's/.*"state":"\([a-z]*\)".*/\1/p' "$NP_SVC" 2>/dev/null | head -n1)
  _pid=$(sed -n 's/.*"pid":\([0-9]*\).*/\1/p' "$NP_SVC" 2>/dev/null | head -n1)
  if [ "$_st" = "ready" ] && [ -n "$_pid" ] && [ -d "/proc/$_pid" ]; then
    printf '%s\n' running
  else
    printf '%s\n' "$_st"
  fi
}

NP_IN=/data/adb/modules/netproxy/config/inbound/inbound.json
NP_CACHE=/data/adb/modules/netproxy/config/singbox/cache.db

# 把 NetProxy 切到 TUN 后端(eBPF 没有 TUN 接口, 本模块没法把热点流量送进去)
np_force_tun() {
  [ -f "$NP_IN" ] || return 1
  [ "$(np_backend)" = "tun" ] && return 0
  [ -f "$NP_IN.kvtbak" ] || cp -f "$NP_IN" "$NP_IN.kvtbak" 2>/dev/null
  sed 's/"backend"[[:space:]]*:[[:space:]]*"ebpf"/"backend": "tun"/' "$NP_IN" > "$NP_IN.kvt.tmp" 2>/dev/null \
    && mv -f "$NP_IN.kvt.tmp" "$NP_IN" 2>/dev/null
  vt_log "NetProxy: 后端 eBPF→TUN(没有 TUN 接口就没法共享给热点)"
  return 0
}

# NetProxy 开关: on = 确保核心跑着(面板开关用)
np_start() {
  [ -x "$NP_CTL" ] || { echo "NetProxy: state=absent backend=none"; return 1; }
  np_force_tun >/dev/null 2>&1
  # 下载规则集走节点常被回 400 → 核心秒退, 先把它改成直连
  np_heal_config >/dev/null 2>&1
  _st=$(np_state)
  [ "$_st" = "running" ] || "$NP_CTL" --timeout 90 service start >/dev/null 2>&1
  _st=$(np_state)
  if [ "$_st" != "running" ]; then
    # 规则集缓存校验失败(sing-box 升级后常见), 清掉强制重下
    rm -f "$NP_CACHE" 2>/dev/null
    "$NP_CTL" --timeout 120 service start >/dev/null 2>&1
    _st=$(np_state)
  fi
  echo "NetProxy: state=$_st backend=$(np_backend) tun=$( [ -n "$(ip link show netproxy 2>/dev/null)" ] && echo yes || echo no )"
  # 核心刚起来: 之前指向 netproxy 的域名规则因为接口不存在被跳过, 现在补建
  [ "$_st" = "running" ] && dom_apply >/dev/null 2>&1
  [ "$_st" = "running" ]
}

# off = 停掉核心。只调 netproxyctl, 不去禁用它自己的开机自启(那是它模块的事)
np_stop() {
  [ -x "$NP_CTL" ] || { echo "NetProxy: state=absent backend=none"; return 0; }
  "$NP_CTL" --timeout 60 service stop >/dev/null 2>&1
  _st=$(np_state)
  if [ "$_st" = "running" ]; then sleep 2; _st=$(np_state); fi
  # 接口没了: 指向 netproxy 的域名规则要重建(否则留着指向已消失网卡的路由)
  [ "$_st" != "running" ] && dom_apply >/dev/null 2>&1
  echo "NetProxy: state=$_st backend=$(np_backend) tun=$( [ -n "$(ip link show netproxy 2>/dev/null)" ] && echo yes || echo no )"
  [ "$_st" != "running" ]
}



# 完整 status 会 dump 一遍 iptables 和路由表(约 1 秒), 面板每次刷新都吃这 1 秒。
show_status_quick() {
  detect_vpn
  detect_tethers
  echo "内核隧道     : ${VPN:-未检测到}  ($(core_desc "$CORE"))"
  echo "NetProxy后端 : $(np_backend)"
  echo "热点/共享接口: ${TETHERS:-未检测到}   上游: $(current_uplink | head -n1)"
  echo "热点国内直连 : $CN_DIRECT (表 $CN_TABLE: $(ip route show table "$CN_TABLE" 2>/dev/null | grep -c '/') 条)"
  echo "本机国内直连 : $LOCAL_CN (表 $LOCAL_CN_TABLE: v4 $(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/') / v6 $(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/'))"
  echo "武装: $(cat "$STATE" 2>/dev/null || echo 0)"
  echo "DNS防污染    : $DNS_MODE  (私人DNS=$(dns_cur_mode) 上游=$DNS_UP_ACTIVE)"
  echo "所在区域     : $(sim_region)"
}

cn_list_count() {  # 统计国内 IP 表文件里的实际条目数(跳过注释和空行)
  [ -f "$1" ] || { echo 0; return 0; }
  grep -cv '^[[:space:]]*\(#\|$\)' "$1" 2>/dev/null
}

show_status() {
  detect_vpn
  detect_tethers
  _rg=$(sim_region)
  case "$_rg" in
    cn|unknown) _strat="国内直连 + 国外走VPN" ;;
    *)          _strat="全部走VPN (人在 $_rg)" ;;
  esac
  echo "内核隧道     : ${VPN:-未检测到}  ($(core_desc "$CORE"))"
  echo "NetProxy后端 : $(np_backend)$( [ "$(np_backend)" = "ebpf" ] && printf '  (eBPF 无 TUN; 需 setup-netproxy-tun.sh 或启用其 shared)' )"
  echo "热点/共享接口: ${TETHERS:-未检测到}   上游: $(current_uplink | head -n1)"
  echo "策略路由表 $TABLE :"
  ip route show table "$TABLE" 2>/dev/null | sed 's/^/  /'
  echo "iprule:"
  ip rule show 2>/dev/null | grep -E "lookup ($TABLE|$CN_TABLE)" | sed 's/^/  /'
  echo "iptables:"
  iptables -t mangle -S PREROUTING 2>/dev/null | grep KVT | sed 's/^/  /'
  iptables -S FORWARD 2>/dev/null | grep KVT | sed 's/^/  /'
  iptables -t nat -S POSTROUTING 2>/dev/null | grep KVT | sed 's/^/  /'
  ip6tables -S FORWARD 2>/dev/null | grep KVT | sed 's/^/  /'
  echo "CN_DIRECT    : $CN_DIRECT (国内网段条数: $(ip route show table "$CN_TABLE" 2>/dev/null | wc -l))"
  echo "本机国内直连 : $LOCAL_CN (网段数: $(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/'))"
  echo "国内IP表     : IPv4 $(cn_list_count "$CNLIST") 条 / IPv6 $(cn_list_count "$CNLIST6") 条 (已生效 $(( $(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/') + $(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/') )) 条)"
  echo "所在区域     : $_rg (自动适配=$( [ "$REGION_AUTO" = 1 ] && echo 开 || echo 关 ) 当前策略=$_strat)"
  echo "共享给热点   : $SHARE"
  echo "工作模式     : $MODE"
  echo "DNS防污染    : $DNS_MODE  (私人DNS=$(dns_cur_mode) 上游=$DNS_UP_ACTIVE)"
  echo "回退表 $TABLE_FB : $(ip route show table "$TABLE_FB" 2>/dev/null | grep -c '/32') 个目标改走VPN"
  echo "模式         : $( [ "$STRICT" = 1 ] && echo '总是阻断' || echo '跟随开热点时的意图' )  武装: $(cat "$STATE" 2>/dev/null || echo 0)"
}

# ---- 区域自适应(国外出差) ----
# 国内 IP 表的意义是"国内站直连、国外站走 VPN"。人在国外时这个假设反过来:
# 访问国内 IP 会被送到当地运营商(绕地球一圈, 常年打不开), 而国外站本来也不用绕。
# 所以检测到不在国内 → 自动关掉国内直连, 全部流量走 VPN(出口固定为 VPS),
# 行为可预期、任何 App 都能用; 回到国内自动恢复, 不用手动切。
sim_region() {
  _iso=$(getprop gs.operator.iso-country 2>/dev/null)
  [ -z "$_iso" ] && _iso=$(getprop gsm.operator.iso-country 2>/dev/null)
  _iso=$(printf '%s' "$_iso" | tr -d ' ')
  case "$_iso" in
    "") printf 'unknown'; return 0 ;;
  esac
  # 双卡是 "cn,cn" / "cn,us": 只要有一张是国内卡就按国内处理
  case ",$_iso," in
    *,cn,*) printf 'cn' ;;
    *)      printf '%s' "$(printf '%s' "$_iso" | cut -d, -f1)" ;;
  esac
}

region_apply() {
  [ "$REGION_AUTO" = "1" ] || return 0
  _r=$(sim_region)
  [ -n "$_r" ] || _r=unknown
  if [ "$_r" = "$REGION" ]; then
    REGION_HITS=$((REGION_HITS+1))
  else
    REGION="$_r"; REGION_HITS=1; return 0
  fi

  # 只有明确读到"非中国"的国家码才算在国外。
  # 空值 / unknown 一律按国内处理 —— 曾因为拿到空字符串被判成国外,
  # 把整张国内直连表拆掉(日志里那条 "区域: (国外)" 就是它), 表现为国内 App 全走 VPN。
  case "$REGION" in
    ""|cn|unknown) _abroad=0 ;;
    *)             _abroad=1 ;;
  esac

  if [ "$_abroad" = "1" ]; then
    # v7.0 出国模式: 本地SIM上网(当地无墙,最快) + Tailscale精确回家, 不再把全部流量塞VPN。
    LOCAL_CN=0
    CN_DIRECT=0
    abroad_enter >/dev/null 2>&1
    if [ "$REGION_APPLIED" != "$REGION" ]; then
      REGION_APPLIED="$REGION"
      vt_log "区域: $REGION(国外) → 本地SIM上网 + Tailscale内网回家; DNS交还系统"
    fi
    return 0
  fi

  # 回国/国内: 退出出国模式(撤掉原生覆盖表, 恢复DNS防污染), 再建国内直连表
  abroad_exit >/dev/null 2>&1
  # 国内/未知: 连续 3 轮(约6秒)一致才恢复, 防双卡抖动反复重建 6000 条路由
  if [ "$REGION_HITS" -lt 3 ]; then
    LOCAL_CN=0        # 判定还没稳定, 先别建表(建一次要一分钟)
    return 0
  fi
  if [ "$REGION_APPLIED" != "$REGION" ]; then
    REGION_APPLIED="$REGION"
    vt_log "区域: 国内(或未知) → 国内直连分流"
  fi
}

watch_loop() {
  # ---- 单实例锁 ----
  # 面板自愈 / 看门狗 / 手动重启会同时拉起多个守护。多实例互相 flush 对方的 1603 表、
  # 抢着重写 DNS 上游 —— 实测同时跑过 4 个, 表现就是"分流时好时坏、面板打开很慢"。
  LOCK=/data/adb/kvt-watch.lock
  if ! mkdir "$LOCK" 2>/dev/null; then
    _op=$(cat "$LOCK/pid" 2>/dev/null)
    # pid 文件可能有微秒级空窗(另一个实例刚 mkdir 完还没写 pid), 等一拍再看
    [ -z "$_op" ] && { sleep 1; _op=$(cat "$LOCK/pid" 2>/dev/null); }
    # v5.3: PID复用防护 —— 只看 /proc/$pid 存在会被"pid被别的App占用"骗到
    # (实测守护pid=12819死后被 com.motorola.aiservices 复用, 锁永不可重建,
    #  看门狗每20秒拉起一次又每次退出 → 守护/DNS/分流自愈全停)。
    # 必须再校验该进程的 cmdline 确实是本模块的 kvt.sh watch, 才算守护活着。
    _op_alive=0
    if [ -n "$_op" ] && [ -d "/proc/$_op" ] && \
       tr '\0' ' ' < "/proc/$_op/cmdline" 2>/dev/null | grep -q 'kvt.sh watch'; then
      _op_alive=1
    fi
    if [ "$_op_alive" = "1" ]; then
      vt_log "已有守护在跑(pid=$_op), 本实例退出"
      exit 0
    fi
    rm -rf "$LOCK" 2>/dev/null
    mkdir "$LOCK" 2>/dev/null || exit 0
  fi
  printf '%s\n' "$$" > "$LOCK/pid" 2>/dev/null
  # 一拍之后确认锁还属于自己: 同时启动的两个实例在这里决出唯一赢家
  sleep 1
  if [ "$(cat "$LOCK/pid" 2>/dev/null)" != "$$" ]; then
    vt_log "检测到并发启动, 本实例(pid=$$)退出"
    exit 0
  fi
  # v4.8: 退出时只删"属于自己的"锁 —— 若锁已被新实例接管, 不能误删新实例的锁
  trap '[ "$(cat /data/adb/kvt-watch.lock/pid 2>/dev/null)" = "$$" ] && rm -rf /data/adb/kvt-watch.lock 2>/dev/null' EXIT
  # v5.6: 清理被 kill 的旧并发实例残留的临时状态文件(只删5分钟以上的,
  # 避免误删面板进程正在写的), 以及旧版遗留的孤儿 kvt-lifeline.pid。
  find /data/adb -maxdepth 1 -name 'kvt-*.tmp.*' -mmin +5 -delete 2>/dev/null
  find /data/adb -maxdepth 1 -name 'kvt-*.status.tmp.*' -mmin +5 -delete 2>/dev/null
  if [ -f /data/adb/kvt-lifeline.pid ]; then
    _olp=$(cat /data/adb/kvt-lifeline.pid 2>/dev/null)
    [ -z "$_olp" ] || [ ! -d "/proc/$_olp" ] && rm -f /data/adb/kvt-lifeline.pid 2>/dev/null
  fi

  ARMED=$(cat "$STATE" 2>/dev/null); [ -n "$ARMED" ] || ARMED=0
  PREV_TETHERS=""
  LAST=""
  # 网络指纹初始化为当前值: 开机已经建过表了, 别在第一轮就误判"网络变化"重复建 9700 条
  _iu=$(current_uplink 2>/dev/null | head -n1)
  _ig=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $_iu .*/\1/p" | head -n1)
  _nid0=$(dumpsys connectivity 2>/dev/null | sed -n 's/.*Active default network: *\([0-9]*\).*/\1/p' | head -n1)
  _cv0="x"
  [ -n "$_iu" ] && _cv0=$(cat "/sys/class/net/$_iu/carrier" 2>/dev/null || echo x)
  _mdef0=$($IP -4 route show table main 2>/dev/null | grep -m1 "^default" | grep -oE "dev [a-z0-9_]+" | awk "{print $2}")
  NET_FP="$_iu|$_ig|$_nid0|c$_cv0|m${_mdef0:-none}|gok"
  TICK=0
  NP_HINT_LOG=0
  # 开机先判断所在地: 人在国外就别去建 6000 条国内路由(建了也得马上拆)
  REGION=$(sim_region); REGION_HITS=3
  region_apply
  vt_log "守护启动 pid=$$ 内核优先级=$CORES 轮询=${INTERVAL}s CN_DIRECT=$CN_DIRECT LOCAL_CN=$LOCAL_CN SHARE=$SHARE MODE=$MODE 区域=$REGION"
  # DNS 优先: 开机缓存是空的, 越早接管越不会把污染结果写进缓存
  [ "$DNS_FIX" = "1" ] && dns_apply >/dev/null 2>&1
  # 本机国内直连与热点无关(6000+ 条路由要跑一分钟, 放后面慢慢建)
  [ "$LOCAL_CN" = "1" ] && apply_local_cn >/dev/null 2>&1
  # 启动时从缓存重建(不 ping 域名, 避免卡死), 下次主动刷新才解析
  dom_rebuild_cache >/dev/null 2>&1
  # v3.6: 初始化 MTIME 为当前值, 避免第一轮 mtime 检测误判"配置变化"触发 ping 卡死
  DOM_MTIME=$(stat -c %Y "$DOM_CONF" 2>/dev/null)
  SIM_CONF_MTIME=$(stat -c %Y "$SIM_CONF" 2>/dev/null)
  SIM_ENABLE_MTIME=$(stat -c %Y "$SIM_ENABLE_FILE" 2>/dev/null)
  # NetProxy 下载器改直连(否则核心一启动就因规则集 400 退出), 先写一版状态缓存给面板
  np_heal_config
  TICK=0
  write_stat_cache

  while :; do
    TICK=$((TICK+1))
    # v7.40: 每轮只采一次出口, 后面的调用共用(_current_uplink_raw 里有 ping, 很贵)
    refill_uplink
    # 单实例锁持续校验: 手动重启/看门狗竞态时, 旧实例可能没写锁却还在跑,
    # 两个守护互相 flush 路由表 → 分流时好时坏。连续 2 次确认不属于自己才退出。
    _lockpid=$(cat "$LOCK/pid" 2>/dev/null)
    if [ "$_lockpid" != "$$" ]; then
      LOCK_MISS=$(( ${LOCK_MISS:-0} + 1 ))
      [ "$LOCK_MISS" -ge 2 ] && {
        vt_log "锁已被接管(pid=$_lockpid), 本实例$$退出"
        exit 0
      }
    else
      LOCK_MISS=0
    fi
    # FIX(2026-11-27): 尊重 KernelSU/APatch 的模块禁用。用户在管理器里点"禁用"
    # 后会生成 $MODDIR/disable, 此时必须自拆全部规则(含 DNS/国内表)并退出,
    # 让内核 VPN 独立运行 —— 否则看门狗/守护会一直重装, 禁用形同虚设。
    # v7.11 禁用时不再"全清"(会连DNS劫持链一起清 → 流量被丢给shellscaled的1053死代理 → 全网不通)。
    #   只清本模块自己的路由/表/状态, 保留 DNS 劫持链让解析继续可用。
    #   (disable 文件由 KernelSU 面板"禁用模块"自动生成, 点一下就中招, 必须防住)
    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
      vt_log "检测到模块被禁用/卸载, 仅清理本模块路由与状态(保留DNS解析能力)"
      cleanup_rules quiet >/dev/null 2>&1
      clear_block quiet >/dev/null 2>&1
      cleanup_local_cn >/dev/null 2>&1
      dom_cleanup >/dev/null 2>&1
      app_cleanup >/dev/null 2>&1
      dns_dnat_flush >/dev/null 2>&1
      dns_v6_reject_off >/dev/null 2>&1
      echo 0 > "$STATE" 2>/dev/null
      setprop net.dnschange "$(( $(date +%s) % 1000000 ))" 2>/dev/null
      exit 0
    fi
    # 热重载配置: 面板上关共享/改模式要能立即生效, 不用重启守护
    [ -f "$CONF" ] && . "$CONF"
    # 区域判定必须在热重载之后: 它会覆盖 LOCAL_CN(国外 = 不建国内直连表)
    region_apply
    detect_vpn
    detect_tethers

    # ---- v3.1 off 模式: 用户关闭VPN, 手机无条件走原生网口 ----
    # 必须放在所有分流/DNS逻辑之前: 清掉本模块全部规则, 并用高优先级路由
    # 覆盖 Tailscale/V2Ray 可能还在的全局规则, 保证真正回到原生网络。
    # 需要走原生的两种情况:
    #   ① 用户明确选了 off
    #   ② 用户指定了某个内核, 但它此刻没运行(detect_vpn 返回空) —— 不能让别的VPN偷偷接管
      # v7.40.7 IPv6 黑洞保护(根因级修复):
    #   实测(两个 WiFi): 当前出口没有 v6 地址, 但 Tailscale 在表 52 里有 v6 默认路由(fd7a:),
    #   系统也没有真实 v6 出口 → 应用先试 IPv6 就卡 5 秒:
    #     curl 默认 https://www.baidu.com = 000/5.0s，电报/谷歌全 000；
    #     加一条 v6 REJECT 后: baidu=200/0.29s, telegram=302, google=200。
    #   规则只拦 "全局单播 v6(2000::/3)", 不碰 fd7a/fe80 本地地址。
    #   不再用“接口有无 v6 地址”猜(实测会误判): 每 60 秒真测一次 ——
    #   先扯掉规则放行 2 秒试探, 通就继续保持放开, 不通立刻装回快拒。
    #   实测: 蜂窝直连时 v6 通(baidu 200/0.28s) → 放开; WiFi(VPN) 下 v6 黑洞 → 拒绝。
    #   判据用"v6 实际走哪里"(稳定、无副作用, 比试探更可靠):
    #     命中我们自己的国内表 或 直上物理口(rmnet/wlan) → v6 能用 → 放开(删规则)
    #     仍走隧道(tailscale0/tun 且不在 1603) → v6 黑洞 → 快拒
    #   实测: 蜂窝下 v6 走 1603→rmnet_data3 → 放开后 v6 baidu=200;
    #         xiuche WiFi 下 v6 走 table 52 tailscale0 → 快拒后 v4=0.3s。
    if [ $((TICK % 30)) -eq 1 ]; then
      _r6=$(ip -6 route get 2400:3200::1 2>/dev/null | head -n1)
      _d6=$(printf '%s' "$_r6" | sed -n 's/.*dev \([a-z0-9_]*\).*/\1/p')
      _t6=$(printf '%s' "$_r6" | sed -n 's/.*table \([0-9]*\).*/\1/p')
      _v6good=0
      if [ "$_t6" = "$LOCAL_CN_TABLE" ]; then
        _v6good=1
      else
        case "$_d6" in rmnet*|r_rmnet*|ccmni*|wlan*) _v6good=1 ;; esac
      fi
      if [ "$_v6good" = "1" ]; then
        ip6tables -D OUTPUT -d 2000::/3 -j REJECT 2>/dev/null
      else
        ip6tables -C OUTPUT -d 2000::/3 -j REJECT 2>/dev/null || \
          ip6tables -I OUTPUT 1 -d 2000::/3 -j REJECT 2>/dev/null
      fi
    fi
  # v7.40.6 隧道健康探测(必须在主线程做: 变量要留给下面的降级判断)
    #   接口在 ≠ 出口能用。实测汽修厂 WiFi: tailscale0 有 IP, 但 8.8.8.8/1.1.1.1/电报/谷歌全不通。
    if [ $((TICK % 10)) -eq 1 ]; then
      if [ -z "$VPN" ]; then
        TUN_FAIL=0; STAT_TUNPROBE=-1
      elif timeout 2 ping -c1 -W1 1.1.1.1 </dev/null >/dev/null 2>&1; then
        TUN_FAIL=0; STAT_TUNPROBE=1
      else
        TUN_FAIL=$(( ${TUN_FAIL:-0} + 1 )); STAT_TUNPROBE=0
      fi
      printf '%s %s %s\n' "$(date +%s)" "${STAT_TUNPROBE:--1}" "${TUN_FAIL:-0}" > /data/adb/kvt.tunprobe 2>/dev/null
    fi
    _vm="${VPN_MODE:-auto}"
    _need_native=0
    _auto_native=0
    if [ "$_vm" = "off" ]; then
      _need_native=1
    elif [ -z "$VPN" ]; then
      if [ "$_vm" != "auto" ]; then
        _need_native=1
        _novpn_ticks=0
        [ $((TICK % 10)) -eq 1 ] && vt_log "内核VPN模式=$_vm: 指定内核未运行, 走原生网络(不切到别的VPN)"
      else
        # 2026-12-11 用户要求: auto模式下隧道持续不可用 → 自动切原生网络, 本机照常上网
        #   (此前只处理 VPN_MODE=off, 隧道挂掉后分流表仍指向死网卡 → 国内App断网, 西瓜就是这个)
        #   15秒防抖: 避免隧道短暂重连抖动就撤分流
        _novpn_ticks=$(( ${_novpn_ticks:-0} + 1 ))
        # v7.40 触发式: 网络事件由 net-event.sh 即时记录, 这里只做 3 秒确认,
        #   不再死等 15 秒; 抖动由下面的"恢复要连续 8 秒"来兜。
        if [ "$_novpn_ticks" -ge 3 ]; then
          _need_native=1
          # v7.40: 只在“刚进入原生态”时记一条。原来每 30 轮打一次
          #   "隧道持续不可用(31s)", 既是日志噪音, 数字也随时间虚增(计数器不停加)。
          if [ "${_last_mode:-}" != "off" ]; then
            vt_log "auto模式: 隧道不可用 ${_novpn_ticks}s, 切原生网络保护本机上网"
          fi
        fi
      fi
    else
      _novpn_ticks=0
      _vpn_up_ticks=$(( ${_vpn_up_ticks:-0} + 1 ))
      # v7.40.6 隧道假死: 接口在、出口不通(实测汽修厂 WiFi 就是这样: tailscale0 有 IP,
      #   8.8.8.8/1.1.1.1/电报/谷歌全不通, 但模块之前看着一切正常)。
      #   连续 6 次探测失败(约 60 秒) → 走原生网络, 至少本机能正常上网、不往死隧道里填流量。
      if [ "${TUN_FAIL:-0}" -ge 6 ]; then
        _need_native=1
        if [ "${_last_mode:-}" != "off" ]; then
          vt_log "隧道出口不通 ${TUN_FAIL} 次探测, 切原生网络(此网络可能连不上出口节点)"
        fi
      fi
    fi
    if [ "$_need_native" = "1" ]; then
      # 进入原生态就重置“隧道已稳定”计数: 之后要连续 8 秒真通才切回(防抖动来回跳)
      _vpn_up_ticks=0
      # 只在首次进入原生态清理一次(避免每轮 fork 大量 iptables 命令耗电)
      if [ "${_last_mode:-}" != "off" ]; then
        cleanup_rules quiet >/dev/null 2>&1
        clear_block quiet
        cleanup_local_cn >/dev/null 2>&1
        dom_cleanup >/dev/null 2>&1
        app_cleanup >/dev/null 2>&1
        # 只有用户明确 off 才交还系统DNS; auto因隧道掉线进来时保留DNS能力(chinadns独立双上游不依赖VPN)
        [ "$_vm" = "off" ] && dns_restore >/dev/null 2>&1
        _last_mode=off
        [ "$_vm" = "off" ] && vt_log "内核VPN模式=off: 已清掉全部分流/DNS规则, 切回原生网络"
      fi
      native_on >/dev/null 2>&1
      echo 0 > "$STATE" 2>/dev/null
      [ "${FO_ENABLE:-1}" = "1" ] && dns_failopen_guard
      net_autoheal
      write_stat_cache
      sleep "$INTERVAL"
      continue
    else
      # 从原生切回可接管模式: 撤掉原生网口规则, 主动重建域名定向/应用直连
      # (off 时 app_cleanup/dom_cleanup 清过表和状态文件, 它们的 mtime 没变,
      #  守护的"配置 mtime 变化才重建"逻辑不会触发 → 必须在这里显式重建,
      #  否则切回来后咸鱼等 App 的直连规则丢失, 又走 VPN)
      if [ "${_last_mode:-}" = "off" ] && [ "${_vpn_up_ticks:-0}" -lt 8 ]; then
        # v7.40 不对称迟滞: 隧道刚回来先观察满 8 秒再切回(防抖动来回跳),
        #   期间继续走原生网, 不让用户在半成品状态里断网。
        write_stat_cache
        sleep "$INTERVAL"
        continue
      fi
      if [ "${_last_mode:-}" = "off" ]; then
        native_off >/dev/null 2>&1
        _last_mode="$_vm"
        [ -f "$APP_CONF" ] && app_apply >/dev/null 2>&1
        dom_rebuild_cache >/dev/null 2>&1
        vt_log "内核VPN模式=$_vm: 撤销原生网口规则, 从缓存重建域名直连, 重新接管VPN"
      fi
    fi

    NEW_T=""
    for t in $TETHERS; do
      case " $PREV_TETHERS " in *" $t "*) ;; *) NEW_T="$NEW_T $t" ;; esac
    done
    NEW_T=$(echo $NEW_T)
    if [ -n "$NEW_T" ]; then
      if [ -n "$VPN" ]; then ARMED=1; else ARMED=0; fi
      echo "$ARMED" > "$STATE" 2>/dev/null
    fi
    if [ -z "$TETHERS" ] && [ -z "$VPN" ] && [ "$ARMED" != "0" ]; then
      ARMED=0; echo 0 > "$STATE" 2>/dev/null
    fi
    PREV_TETHERS="$TETHERS"

    if [ "$(np_backend)" = "ebpf" ] && [ -z "$VPN" ] && [ "$NP_HINT_LOG" = "0" ]; then
      vt_log "提示: NetProxy 当前为 eBPF 后端, 没有 TUN 接口; 面板上点「NetProxy 修复」可切到 TUN 后端"
      NP_HINT_LOG=1
    fi
    # NetProxy 重新生成配置后会把下载器改回走节点(节点回 400 → 核心起不来), 定期检查一次
    [ $((TICK % 30)) -eq 0 ] && np_heal_config

  # ---- WiFi <-> 蜂窝 切换: 每轮都对比网络指纹, 变了立刻重建 ----
  # 切网瞬间 netd 会清掉策略路由表、VPN 隧道会重连。旧逻辑每 30 秒才查一次出口,
  # 且出口名没变(比如都是 wlan0 重连)就不重建 → 网关还是旧的 → 国内全断。
  # 指纹 = 出口设备 + IPv4 网关, 任一变化就重建(2 秒内响应)。
  # v7.40 触发式: 只有 net-event.sh 写了触发标记(真实网络事件)或每 60 秒,
  #   才重算这套昂贵指纹(dumpsys + table all + carrier + neigh ≈ 118 ms)。
  #   没有事件时整块跳过 —— 这才是"不空等"的关键。
  _trig=$(cat /data/adb/kvt-net.trigger 2>/dev/null); [ -n "$_trig" ] || _trig=0
  if [ "$_trig" != "${NET_TRIG:-0}" ] || [ $((TICK % 60)) -eq 0 ]; then
  NET_TRIG="$_trig"
  _nu=$(current_uplink 2>/dev/null | head -n1)
  _ng=""
  [ -n "$_nu" ] && _ng=$(ip -4 route show table all 2>/dev/null | sed -n "s/^default via \([0-9][0-9.]*\) dev $_nu .*/\1/p" | head -n1)
  # v6.4: 指纹加入netId —— WiFi A→B即使接口名(wlan0)和网关(192.168.1.1)都相同,
  # netId也会变(Active default network), 避免"同名同网关"切网被完全漏判。
  # netId 直接取值(不依赖 current_uplink 内部赋值: 它在 $(...) 子shell 里, 赋值传不回父shell)
  _nid=$(dumpsys connectivity 2>/dev/null | sed -n 's/.*Active default network: *\([0-9]*\).*/\1/p' | head -n1)
  # v7.24 指纹加入 carrier —— 旧指纹只有 出口|网关|netId, 而网关取自 `table all`,
  #   它同时包含 table wlan0 等分网络表: 实测 WiFi 主表 default 被删后(12:35:34),
  #   table wlan0 里那条还在 → 指纹不变 → 不重建, 一直等到 Android 改 netId(12:37:21)
  #   才触发, 中间 107 秒表1603仍指向正在失效的 wlan0 → 本机流量黑洞。
  #   carrier 是链路层信号, WiFi 一掉立刻变, 不依赖 Android 的网络评估流程。
  _cv="x"
  [ -n "$_nu" ] && _cv=$(cat "/sys/class/net/$_nu/carrier" 2>/dev/null || echo x)
  # v7.25 再加 main 表 default + 网关 ARP 状态 ——
  #   实测 12:35:34 发生 `Deleted default dev wlan0` 时, carrier 还是 1(物理链没断),
  #   而网关取自 `table all`(table wlan0 里那条还在) → 指纹不变 → 一直等到
  #   12:37:21 Android 改 netId 才重建, 中间 107 秒表1603 指向失效 wlan0 → 流量黑洞。
  #   main 表 default 一删, 指纹立刻变 → 2 秒内重建(守护轮询=1s)。
  #   避免 STALE 正常老化引起指纹抖动 → 反复重建 9700 条路由。
  #   开销: ip neigh 查询实测 6.6ms/次, 本地内核调用, 无网络 I/O。
  _mdef=$($IP -4 route show table main 2>/dev/null | sed -n 's/^default.*dev \([a-z0-9_]*\).*/\1/p' | head -n1)
  _arps=ok
  if [ -n "$_ng" ] && [ -n "$_nu" ]; then
    _ast=$($IP neigh show dev "$_nu" "$_ng" 2>/dev/null | awk '{print $NF}' | head -n1)
    case "$_ast" in FAILED|INCOMPLETE) _arps=bad ;; esac
  fi
  _fp="$_nu|$_ng|$_nid|c$_cv|m${_mdef:-none}|g$_arps"
  if [ "$_fp" != "$NET_FP" ]; then
    if [ -n "$_nu" ] && [ -n "$_ng" ]; then
      vt_log "网络变化: ${NET_FP:--} -> $_fp, 重建分流"
      NET_FP="$_fp"
      DNS_BAD_TICKS=0
      # 出口变了: 国内直连表 + DNS 劫持规则都要跟着换
      [ "$LOCAL_CN" = "1" ] && apply_local_cn >/dev/null 2>&1
      [ "$DNS_FIX" = "1" ] && dns_apply >/dev/null 2>&1
      # v5.2: 切网后 netd 缓存里可能残留被污染的解析结果, 刷一次缓存,
      # 并让污染巡检器下一轮立刻介入(low-freq 探测 + 必要时自动 dns_repair)。
      [ "$DNS_FIX" = "1" ] && {
        setprop net.dnschange "$(( $(date +%s) % 1000000 ))" 2>/dev/null
        dns_pollution_kick
      }
      # v6.4: 切网时清掉net_autoheal残留冷却, 否则切网触发的即时修复被退避跳过最多30秒
      HEAL_COOLDOWN=0
      NET_HEAL_FAIL=0
      # 域名定向的 /32 主机路由是按当时的网关建的, 换网后网关变了 → 必须重建
      # 换网用缓存CIDR重建(不 ping, 避免卡死), 下次主动刷新才重新解析域名
      dom_rebuild_cache >/dev/null 2>&1
      # 应用直连同理: 表 1605 的默认网关是旧网卡的, 换网后要指到新网卡
      [ -f "$APP_CONF" ] && app_apply >/dev/null 2>&1
      # v4.6: 切网后主动验证+修复, 直到网络真正可用
      # 必须强制探测: 切网时 NET_HEAL_FAIL 刚被清零, 否则会被 v7.1 的10秒降频挡住
      HEAL_FORCE=1
      net_autoheal
    fi
  fi
  fi  # v7.40 指纹门控(仅在网络事件/60秒时进入)

  # 本机分流: 不能只看"规则在不在", 还要看"表里到底有没有路由"。
  # 实测重启/切网后, 1603 的路由会被外部(netd / VPN 重配)清掉而规则还留着;
  # 旧逻辑只检查规则 → 永远不重建 → 国内流量静默落回 VPN(西瓜视频巨慢)。
  if [ "$LOCAL_CN" = "1" ]; then
      if ! ip rule show 2>/dev/null | grep -q "lookup $LOCAL_CN_TABLE"; then
        apply_local_cn >/dev/null 2>&1
      else
        # v7.28 CPU优化: 大表自愈检查降频到每5秒一次。
        #   实测 `ip route show table 1603 | grep -c /` 单次要读 6000+ 行路由(≈17MB netlink 数据),
        #   而这行原本在主循环里【每秒】执行 → 每秒白读17MB, 是主守护 ~1% CPU 的头号来源。
        #   降到每5秒: 切网后最迟5秒发现表被清空并重建(原本最坏也是10秒的TICK%10路径),
        #   用户完全无感, CPU 降到 ~0.2%。
        _cn_chk=$(( ${_cn_chk:-0} + 1 ))
        if [ $((_cn_chk % 5)) -eq 1 ]; then
        _c=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
        _c6=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | grep -c '/')
        _cn_chk_cached=$_c
        _cn_chk6_cached=$_c6
        else
        _c="${_cn_chk_cached:-0}"
        _c6="${_cn_chk6_cached:-0}"
        fi
        # IPv6 表空了也要重建(蜂窝口刚起来时 v6 建失败, v4 满 v6 空→国内 IPv6 走 VPN)
        # 但运营商此刻没下发 IPv6 时重建也没用, 先确认物理口有全局 v6 地址再动
        if [ "$_c" -ge 5500 ] && [ "$_c6" -lt 20 ] && [ $((TICK % 10)) -eq 0 ]; then
          # v7.40.7: 只看当前出口。旧版扫所有网口, 蜂窝有 v6 就重建 → WiFi 下反复写死路由
          _hasv6=0
          for _vif in $(current_uplink 2>/dev/null | head -n1); do
            case "$_vif" in rmnet*|r_rmnet*|ccmni*|wlan*)
              ip -6 -o addr show dev "$_vif" scope global 2>/dev/null | grep -qE 'inet6 (2|3|2001|240e|2408|2409)' && _hasv6=1 && break ;;
            esac
          done
          if [ "$_hasv6" = "1" ]; then
            vt_log "国内 IPv6 表只有 $_c6 条但物理口有 v6 地址, 触发重建"
            apply_local_cn >/dev/null 2>&1
          fi
        fi
        # v7.3: 网关可达性探测已移除 —— VPN环境下 ip route get 网关会命中隧道口导致误判,
        # 且切网(网关变化)已由 netId 指纹 + 表条数校验完整覆盖, 无需重复探测(省电)。
        if [ "$_c" -lt 5500 ]; then
          [ $((TICK % 15)) -eq 0 ] && vt_log "本机国内直连: 表只有 $_c 条路由, 自动重建"
          apply_local_cn >/dev/null 2>&1
        elif [ $((TICK % 15)) -eq 0 ]; then
          # 换网了(WiFi<->蜂窝)但条数没变: 出口没跟着换的话, 国内流量会走错网卡
          _u=$(current_uplink 2>/dev/null | head -n1)
          _d=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | sed -n 's/.*dev \([^ ]*\).*/\1/p' | head -n1)
          if [ -n "$_u" ] && [ -n "$_d" ] && [ "$_d" != "$_u" ]; then
            vt_log "本机国内直连: 出口从 $_d 变成 $_u, 重建"
            apply_local_cn >/dev/null 2>&1
          fi
        fi
      fi
    else
      ip rule show 2>/dev/null | grep -q "lookup $LOCAL_CN_TABLE" && cleanup_local_cn >/dev/null 2>&1
    fi

    # ---- 域名定向分流 ----
    # 放在 SHARE 分支之前: 关掉热点共享时, 域名定向照样要对本机生效。
    # v3.6: 平时不主动 ping 域名! 只在配置 mtime 变化(用户面板点保存/刷新)时解析。
    # 旧版每 5 分钟 + 每 44 秒重解析所有域名, ping 卡住会拖死守护(实测卡死10分钟)。
    _dm=$(stat -c %Y "$DOM_CONF" 2>/dev/null)
    if [ -n "$_dm" ] && [ "$_dm" != "${DOM_MTIME:-}" ]; then
      DOM_MTIME="$_dm"
      # 不 ping: 面板保存时已在自己进程里 domapply 解析; 守护这里只从缓存重建路由
      dom_rebuild_cache >/dev/null 2>&1
      vt_log "域名定向: 配置已更新, 从缓存重建路由"
    fi

    # ---- 流量定向模拟 (v3.6): 同样只在配置变化时解析, 平时不 ping ----
    _sm=$(stat -c %Y "$SIM_CONF" 2>/dev/null)
    _se=$(stat -c %Y "$SIM_ENABLE_FILE" 2>/dev/null)
    if [ "$_sm$_se" != "${SIM_CONF_MTIME:-}${SIM_ENABLE_MTIME:-}" ]; then
      SIM_CONF_MTIME="$_sm"; SIM_ENABLE_MTIME="$_se"
      # 不 ping: 面板保存时已解析; 守护只从缓存重建
      vt_log "流量定向模拟: 配置/开关更新, 从缓存重建路由"

    fi

    # v7.19 路由模式: global=所有本机流量走VPN; smart=撤掉, 交还局部直连
    mode_route_apply

    # ---- 应用直连(按 UID) ----
    # 规则本身换网不失效(uid 不看网口), 但表 1605 的默认网关要看网卡, 换网必须重建;
    # 配置变了立即重建, 否则每 5 分钟复查一次(防 uid 变/应用重装)
    # v7.37 开机先建一次域名定向表(加速用): 否则开机后前60秒白名单App的国外站
  #   没有加速, 只能等 TCP 超时回退(实测 youtube 000)。
  # v7.39: 同上, 开机那次也放后台(它也要 47 秒, 不能拖住启动)
  if [ -s "$DOM_CONF" ] && dom_lock_free; then
    # 必须起独立进程: 子 shell 里 $$ 仍是父(主守护)pid, 锁会被永远判为"活着"。
    # 独立进程有自己的 pid 与 `kvt.sh domapply` cmdline, dom_lock_free 才能确定性判活。
    setsid sh "$MODDIR/bin/kvt.sh" domapply >/dev/null 2>&1 </dev/null &
  fi
  # v7.15 切网后强制重建应用直连表: 蜂窝IP/网关会变(如 10.84.99.126 -> 10.148.53.63),
    #   而 netd 切网时会清空策略表 → 表1605变空 → uidrange规则查空表 → 流量落到下一条规则
    #   → 被 Tailscale 表52 接管 → 走VPN → 直连App(如AI模型请求)全部断线。
    #   症状: "开VPN就断, 关VPN就好"。根因就是这里。判据: 表内default网关≠当前物理网关。
    _acur=$(app_iface_auto 2>/dev/null)
    _agw_now=""
    [ -n "$_acur" ] && _agw_now=$(dom_gw_for "$_acur" 2>/dev/null)
    _agw_tab=$($IP -4 route show table "$APP_TABLE" 2>/dev/null | sed -n 's/^default via \([0-9][0-9.]*\).*/\1/p' | head -n1)
    if [ -n "$_agw_now" ] && [ "$_agw_tab" != "$_agw_now" ]; then
      app_apply
      [ "$APP_N" -gt 0 ] && vt_log "应用直连: 网关已变($_agw_tab -> $_agw_now), 已重建直连表"
    fi
    _am=$(stat -c %Y "$APP_CONF" 2>/dev/null)
    if [ -n "$_am" ] && [ "$_am" != "${APP_MTIME:-}" ]; then
      APP_MTIME="$_am"
      app_apply
      [ "$APP_N" -gt 0 ] && vt_log "应用直连: 配置已更新, 生效 ${APP_N} 个(失败 ${APP_BAD})"
    elif [ -f "$APP_CONF" ] && [ $((TICK % 150)) -eq 0 ]; then
      app_apply
    fi

    # v7.35 修「域名定向加速会失效」:
    #   问题: dom_apply 只在【NetProxy 启停】和手动执行时调用, 没有周期性刷新。
    #         而 YouTube/Google 都是 CDN 轮换 IP —— 解析出的旧 /32 很快失效,
    #         表1604 里的条目指向的 IP 已经不再被使用 → 加速效果悄悄消失,
    #         白名单App又要退回等 TCP 超时(约30秒)才能回退。
    #   修法: 每 5 分钟(300轮)自动重建一次域名定向表, 跟随 DNS 变化。
    #         代价: 一次 dom_apply(解析几个域名, 毫秒级), 5分钟一次可忽略。
    # v7.37 修「域名定向刷新不可靠」:
    #   旧写法用 TICK % 300 == 0 —— TICK 是主循环计数器, 守护重启后从0重新数,
    #   只有恰好数到300/600的【那一秒】才命中; 若那一秒守护正在做别的事(建6000条表),
    #   就会整个错过, 而且要等下一个300(5分钟)才有机会 → 表1604长期为空,
    #   白名单App的国外站就没了加速, 又要等TCP超时回退(实测表1604空 → youtube 000)。
    #   修法: 用独立计数器(不受TICK重置影响) + 到点无条件执行, 且开机先跑一次。
    DOM_TICK=$(( ${DOM_TICK:-0} + 1 ))
    if [ $((DOM_TICK % 60)) -eq 1 ] && [ -s "$DOM_CONF" ]; then
      # v7.39 修「守护被反复杀掉导致断网」:
      #   dom_apply 要逐个 DNS 解析配置里的域名(每个 timeout 3 ping), 实测 17 个域名
      #   合计 47 秒 —— 同步跑会把主循环堵住 47 秒, 守护看起来像"卡死"。
      #   (实测 2026-12-11 19:58~20:01: 看门狗连续三次报"心跳超时"并强制重启,
      #    用户侧表现为网络反复中断。)
      #   修法: 放后台跑, 主循环立即继续 —— 域名定向表晚几十秒建好不影响其他功能。
      #   用锁文件保证同一时刻只有一个 dom_apply 在跑, 避免堆积。
      if dom_lock_free; then
        # 同上: 独立进程, 锁的 pid 才是真实持有者
        setsid sh "$MODDIR/bin/kvt.sh" domapply >/dev/null 2>&1 </dev/null &
      fi
    fi

    # 用户关掉"共享VPN给热点" 或 模式=off → 只停热点接管, 本机分流与DNS照常
    if [ "$SHARE" != "1" ] || [ "$MODE" = "off" ]; then
      [ "$ARMED" = "0" ] || { ARMED=0; echo 0 > "$STATE" 2>/dev/null; }
      # v7.29 修「拔数据线就暂停, 插上才跑」:
      #   原来这里把 TETHERS 拼进状态串, 而 detect_tethers 会把 rndis*(USB网络口)
      #   当成共享口 —— 于是【拔/插数据线】都会让 CUR 变化, 触发下面那行
      #   cleanup_rules 把 FORWARD/NAT/MANGLE 链全拆了重建, 本机分流在重建期间
      #   失效, 用户感知就是"网络暂停, 插上数据线才跑"。
      #   SHARE!=1 时本机不做热点共享, TETHERS 对本机分流没有意义, 不该参与判定。
      #   SHARE=1 时仍要带上 —— 那时 TETHERS 变化确实要重装热点转发规则。
      if [ "$SHARE" = "1" ]; then
        CUR="off 共享已关闭 (vpn=${VPN:--} tether=${TETHERS:--})"
      else
        # v7.31 修「开WiFi后 VPN 自动切换 → 断网」:
        #   原来 CUR 含 vpn=, 于是【VPN 开关】会被当成"状态变化" → 触发 cleanup_rules
        #   全量拆链重建 → 本机分流瞬断 → 用户感知"断网"。
        #   场景: 开WiFi → ts-watchdog 探测WiFi通外网 → 自动关内核VPN → vpn= 变化 → 拆链。
        #   日志实证: kvt.log 17:15:15 / 17:20:06 / 17:21:03 / 17:33:04 的 "(vpn=-)"。
        #   SHARE!=1 时本机不做热点共享, cleanup_rules 拆的是【热点转发链】,
        #   对本机分流/DNS 毫无用处 → VPN 状态变化不该触发它。
        #   改成固定串: VPN 开关 / WiFi 开关 / USB 插拔 → 一律不拆链, 本机分流零中断。
        #   (真正开/关热点时 TETHERS 会变, 那时才会走上面的 if 分支重装转发规则)
        CUR="off 共享已关闭"
      fi
      if [ "$CUR" != "$LAST" ]; then
        clear_block quiet
        cleanup_rules quiet >/dev/null 2>&1
        vt_log "状态变化: $CUR"
        LAST="$CUR"
      fi
      # 热点规则被清掉了, 但本机国内直连要保住
      # FIX(v3.0): 旧版只查 ip rule 在不在, 不查表内容。netd 在切网/WiFi 重连时会
      # 清空策略路由表但保留 ip rule → 规则还在、表是空的 → 守护以为一切正常,
      # 国内流量(含咸鱼等)静默落回 VPN 出口, 就是"服务器丢失"的根因。
      # 现在实时读表条数: 空表/半表立即重建; 网关不可达时 apply_local_cn 会保留旧表。
      if [ "$LOCAL_CN" = "1" ]; then
        _lc4=$(ip route show table "$LOCAL_CN_TABLE" 2>/dev/null | wc -l)
        _lc6=$(ip -6 route show table "$LOCAL_CN_TABLE" 2>/dev/null | wc -l)
        _rule_ok=$(ip rule show 2>/dev/null | grep -c "lookup $LOCAL_CN_TABLE")
        if [ "${_rule_ok:-0}" -eq 0 ] || [ "${_lc4:-0}" -lt 5500 ]; then
          [ $((TICK % 3)) -eq 0 ] && vt_log "本机直连自愈: v4=${_lc4:-0} v6=${_lc6:-0} rule=${_rule_ok:-0}, 重建"
          apply_local_cn >/dev/null 2>&1
        elif [ "${_lc6:-0}" -lt 20 ] && [ $((TICK % 10)) -eq 0 ]; then
          _anyv6=0
          for _vif in $(list_ifaces); do
            case "$_vif" in rmnet*|r_rmnet*|ccmni*|wlan*)
              ip -6 -o addr show dev "$_vif" scope global 2>/dev/null | grep -qE 'inet6 (2|3|2001|240e|2408|2409)' && _anyv6=1 && break ;;
            esac
          done
          [ "$_anyv6" = "1" ] && apply_local_cn >/dev/null 2>&1
        fi
      fi
      # fail-open 优先, 降级时跳过 dns_guard(否则 IPv6 REJECT 会装回来卡住域名)
      [ "${FO_ENABLE:-1}" = "1" ] && dns_failopen_guard
      [ "$(cat "$FO_STATUS" 2>/dev/null)" = "1" ] || { [ "$DNS_FIX" = "1" ] && dns_guard; }
      # ---- 本机App智能回退 / 下载加速 (v7.1/v7.6) ----
      # 必须放在"关热点"分支的 continue 之前, 否则不共享热点时永远走不到这里
      [ "$MODE" = "smart" ] && [ $((TICK % 5)) -eq 0 ] && local_probe
      [ "$MODE" = "smart" ] && [ $((TICK % 10)) -eq 0 ] && dl_accel
      [ "$MODE" = "smart" ] && [ $((TICK % 15)) -eq 0 ] && app_fb_mark
      # v5.2: 关热点分支有自己的 continue, 单独接入污染巡检(内部自判 FO/隧道)
      dns_pollution_guard
      write_stat_cache
      sleep "$INTERVAL"
      continue
    fi

    if [ -n "$VPN" ] && [ -n "$TETHERS" ]; then
      [ "$ARMED" = "1" ] || { ARMED=1; echo 1 > "$STATE" 2>/dev/null; }
      clear_block quiet
      CUR="on core=$CORE vpn=$VPN tether=$TETHERS"
      if [ "$CUR" != "$LAST" ] || [ $((TICK % 15)) -eq 0 ] || ! iptables -S FORWARD 2>/dev/null | grep -q KVT_FWD; then
        apply_rules quiet >/dev/null 2>&1
      fi
      # 智能模式: 每轮扫描卡住的连接, 把连不上的目标加进 VPN 回退表
      [ "$MODE" = "smart" ] && smart_probe
    elif [ -n "$TETHERS" ] && { [ "$ARMED" = "1" ] || [ "$STRICT" = "1" ]; }; then
      CUR="blocked tether=$TETHERS VPN=未就绪(等重连,不回落到本地网)"
      if [ "$CUR" != "$LAST" ]; then
        cleanup_rules quiet >/dev/null 2>&1
        apply_block quiet
      fi
    else
      CUR="off vpn=${VPN:--} tether=${TETHERS:--} armed=$ARMED"
      if [ "$CUR" != "$LAST" ]; then
        clear_block quiet
        cleanup_rules quiet >/dev/null 2>&1
      fi
    fi

    if [ "$CUR" != "$LAST" ]; then
      vt_log "状态变化: $CUR"
      LAST="$CUR"
    fi
    # fail-open 优先: 隧道/依赖挂了就让 DNS 走系统, 保证原生网络可用。
    # 降级期间跳过 dns_guard, 否则它会把 IPv6 REJECT 装回来, 又把域名卡死。
    [ "${FO_ENABLE:-1}" = "1" ] && dns_failopen_guard
    _fo_now=$(cat "$FO_STATUS" 2>/dev/null)
    if [ "$_fo_now" = "1" ]; then
      : # 降级中, 不接管 DNS
    else
      # DNS 守护: 私人DNS被改回/解析被污染 → 重新接管(每轮都查, 开销很小)
      [ "$DNS_FIX" = "1" ] && dns_guard
      # hosts 兜底: 每 10 分钟刷新一次(DoH 拿真实IP), 开机 overlay 才生效
      # v7.40: 改后台 + 30 分钟冷却。实测一次更新要查 24 个 DoH(每个 1~6 秒),
      #   原来同步跑会把主循环堵 7~24 秒。
      if [ "$DNS_FIX" = "1" ] && [ $((TICK % 300)) -eq 0 ] && [ -f "$MODDIR/bin/hosts-refresh.sh" ]; then
        setsid sh "$MODDIR/bin/hosts-refresh.sh" </dev/null >/dev/null 2>&1 &
      fi
      # v5.2: 切网后 DNS 污染自动巡检(低频+节流, 内部自己判定 FO/隧道)
      dns_pollution_guard
    fi

    # v4.6: 每轮探测网络, 不通就自动修复(net_autoheal内部节流)
    net_autoheal
    write_stat_cache
    sleep "$INTERVAL"
  done
}

case "$1" in
  on)
    detect_vpn || { echo "未检测到内核 VPN TUN(netproxy / xraytun0 / tailscale0)。"; echo "NetProxy 若为 eBPF 后端请先运行 setup-netproxy-tun.sh。"; exit 1; }
    detect_tethers || { echo "未检测到热点/共享接口，请先打开热点或 USB/蓝牙共享。"; exit 1; }
    apply_rules
    show_status
    ;;
  off)
    detect_vpn; detect_tethers
    cleanup_rules; clear_block
    echo 0 > "$STATE" 2>/dev/null
    echo "已停止热点接管(本机分流与DNS不受影响)"
    ;;
  dns)
    case "$2" in
      # 不带第 3 参数时必须沿用 conf 里的 DNS_MODE(默认 off 交给 MagicDNS)。
      # 旧写法 ${3:-dnat} 会把 off 覆盖成 dnat, 面板一开开关就切回 DNAT 到
      # 8.8.8.8 —— 而 exit node 拦 8.8.8.8:53, 用户看到的就是"开了反而没网"。
      on)  DNS_FIX=1; DNS_MODE=${3:-$DNS_MODE}; dns_apply; dns_status ;;
      off) dns_restore; echo "已恢复系统默认DNS" ;;
      status|*) dns_status ;;
    esac
    ;;
  dnsrepair)
    # 面板「刷新修复」: 清污染缓存 + 自动对齐系统侧 + 复测
    dns_repair
    ;;
  localcn)
    case "$2" in
      on)  apply_local_cn && echo "本机国内直连已开启" ;;
      off) cleanup_local_cn; echo "本机国内直连已关闭" ;;
      *)   echo "用法: sh $0 localcn {on|off}"; exit 1 ;;
    esac
    ;;
  domapply)
    dom_apply
    dom_status
    ;;
  domstatus)
    dom_status
    ;;
  domclean)
    dom_cleanup
    echo "域名定向已清理"
    ;;
  appapply)
    app_apply
    app_status
    ;;
  appstatus)
    app_status
    ;;
  appclean)
    app_cleanup
    echo "应用直连已清理"
    ;;
  sim)
    case "$2" in
      on)   echo 1 > "$SIM_ENABLE_FILE"; sim_apply; echo "流量定向模拟: 已开启 (生效 $SIM_N 条)" ;;
      off)  echo 0 > "$SIM_ENABLE_FILE"; sim_apply; echo "流量定向模拟: 已关闭" ;;
      apply) sim_apply; echo "流量定向模拟: 生效 $SIM_N 条 (失败 $SIM_BAD)" ;;
      status)
        [ -f "$SIM_ENABLE_FILE" ] && echo "开关: $(cat "$SIM_ENABLE_FILE")" || echo "开关: 0"
        echo "表 $SIM_TABLE 路由: $(ip route show table "$SIM_TABLE" 2>/dev/null | wc -l) 条"
        ip rule show 2>/dev/null | grep "lookup $SIM_TABLE"
        cat "$SIM_STAT" 2>/dev/null ;;
      *) echo "用法: sh $0 sim {on|off|apply|status}" ;;
    esac
    ;;
  statq)
    show_status_quick
    ;;
  npstate)
    np_state
    ;;
  np)
    # 面板 NetProxy 开关: on/off。NP_WANT 只记录意图(一键修复据此决定要不要拉起它)
    case "$2" in
      on)
        _tmp="$CONF.np.tmp"
        grep -v '^NP_WANT=' "$CONF" 2>/dev/null > "$_tmp"
        printf 'NP_WANT=1\n' >> "$_tmp"
        mv -f "$_tmp" "$CONF" 2>/dev/null
        np_start ;;
      off)
        _tmp="$CONF.np.tmp"
        grep -v '^NP_WANT=' "$CONF" 2>/dev/null > "$_tmp"
        printf 'NP_WANT=0\n' >> "$_tmp"
        mv -f "$_tmp" "$CONF" 2>/dev/null
        np_stop ;;
      status|*) printf 'state=%s backend=%s\n' "$(np_state)" "$(np_backend)" ;;
    esac
    ;;
  heal)
    net_heal
    ;;
  npfix)
    # NetProxy 一键修复: 见 np_heal_config 的说明(节点回 400 导致核心起不来)
    np_heal_config >/dev/null 2>&1
    _st=$(np_state)
    if [ "$_st" = "running" ]; then
      "$NP_CTL" --timeout 90 service restart >/dev/null 2>&1
    else
      "$NP_CTL" --timeout 90 service start >/dev/null 2>&1
    fi
    _st=$(np_state)
    if [ "$_st" != "running" ]; then
      # 规则集缓存校验失败过(sing-box 升级后常见), 清掉强制重下
      rm -f /data/adb/modules/netproxy/config/singbox/cache.db 2>/dev/null
      "$NP_CTL" --timeout 120 service start >/dev/null 2>&1
      _st=$(np_state)
    fi
    echo "NetProxy: state=$_st backend=$(np_backend) tun=$( [ -n "$(ip link show netproxy 2>/dev/null)" ] && echo yes || echo no )"
    ;;
  nptun)
    # 把 NetProxy 从 eBPF 后端切成 TUN: eBPF 没有 TUN 接口, 本模块没法把热点流量送进去
    if [ ! -f "$NP_IN" ]; then echo "NetProxy: state=absent backend=none"; exit 0; fi
    _b=$(np_backend)
    np_force_tun >/dev/null 2>&1
    # 后端变了必须重启核心才生效
    if [ "$_b" != "$(np_backend)" ] && [ "$(np_state)" = "running" ]; then
      "$NP_CTL" --timeout 90 service restart >/dev/null 2>&1
    fi
    np_start
    ;;
  status)
    show_status
    ;;
  watch)
    detect_vpn; detect_tethers
    watch_loop
    ;;
  *)
    echo "用法: sh $0 {on|off|status|watch}"
    exit 1
    ;;
esac
