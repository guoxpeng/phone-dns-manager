#!/system/bin/sh
# 开机守护: 跟随 VPN / 热点状态自动接管
MODDIR=${0%/*}

i=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 3
  i=$((i+1))
  [ $i -gt 100 ] && break
done

# ===== 开机 DNS 保命链(v4.3) =====
# 问题: shellscaled/magic_v2ray 的 shellscaled_dns 链会把 53 REDIRECT 到 127.0.0.1:1053,
#       但开机瞬间 magicdns-proxy(1053)还没起来 → DNS 进黑洞 → 软重启后没网。
# 对策: boot_completed 后立刻装 KVT_BOOT 链, ACCEPT 放行 53(绕过任何劫持), 放 nat OUTPUT 链首。
#       守护起来后 fail-open 会精细接管(有VPN撤掉交隧道, 无VPN用KVT_FO继续放行)。
# 注意: 幂等重建, 不依赖其它模块; 纯 iptables 无 fork 重活, 毫秒级完成。
iptables -t nat -N KVT_BOOT 2>/dev/null
iptables -t nat -F KVT_BOOT 2>/dev/null
iptables -t nat -A KVT_BOOT -p udp --dport 53 -j ACCEPT 2>/dev/null
iptables -t nat -A KVT_BOOT -p tcp --dport 53 -j ACCEPT 2>/dev/null
i=0
while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j KVT_BOOT 2>/dev/null; do i=$((i+1)); done
iptables -t nat -I OUTPUT 1 -j KVT_BOOT 2>/dev/null

# 开机错峰: 各模块(TEESimulator/Vector/netproxy/wx-guard)同时在 service 阶段启动,
# 立刻建 9700 条路由会跟它们抢 CPU → 开机明显卡顿。等系统 load 降下来再干重活。
sleep 12

# 必须 setsid: 用子 shell 后台跑的话, service 阶段结束会被一起回收
setsid sh "$MODDIR/bin/kvt.sh" watch </dev/null >/dev/null 2>&1 &

# DNS 生命线(v4.5): 每2秒确保无VPN时KVT_FO在nat OUTPUT链首, 软重启/切网DNS不断。
# 独立于主守护, 主守护卡住/重启时它仍在, 是最底层的保底。
if [ -f "$MODDIR/bin/dns-lifeline.sh" ]; then
  setsid sh "$MODDIR/bin/dns-lifeline.sh" </dev/null >/dev/null 2>&1 &
fi

# 看门狗: 守护被系统回收时自动拉起(实测会偶发)
setsid sh "$MODDIR/bin/watchdog.sh" </dev/null >/dev/null 2>&1 &

# v7.1 减法: Play Integrity 自愈属于 PIF/TEESimulator 模块职责, 与本DNS模块无关,
# 且本机无 keybox 时它每 6 小时徒劳拉取 CRL(有符号链接/临时文件风险)。已移除。

# v6.0: DNS域名分流守护(chinadns-ng内嵌) —— 国内域名走国内DNS拿国内IP,
# 国外域名走隧道DNS防污染, 保护VPS IP与海外账号。自主可控, 不依赖其它模块DNS。
if [ -f "$MODDIR/bin/chinadns-guard.sh" ]; then
  setsid sh "$MODDIR/bin/chinadns-guard.sh" </dev/null >/dev/null 2>&1 &
fi

# v7.40 网络事件触发器: 监听 netlink(link/route/address/rule), 只有相关变化才写触发标记。
#   主循环据此立刻反应(不再死等轮询), 空闲时几乎不耗 CPU。
if [ -f "$MODDIR/bin/net-event.sh" ]; then
  setsid sh "$MODDIR/bin/net-event.sh" </dev/null >/dev/null 2>&1 &
fi
