#!/system/bin/sh
# 卸载时结束守护并还原全部规则
MODDIR=${0%/*}

# v4.8: 先打 remove 标记, 让 dns-lifeline/watchdog 自查退出(否则卸载后每2秒重建KVT_FO)
touch "$MODDIR/remove" 2>/dev/null
# 杀掉所有辅助进程(按精确进程名, 不误杀自己)
for p in $(for x in /proc/[0-9]*; do c=$(tr '\0' ' ' < $x/cmdline 2>/dev/null); case "$c" in sh\ /data/adb/modules/kernel-vpn-tether/bin/*) echo "${x##*/}";; esac; done 2>/dev/null); do
  kill -9 "$p" 2>/dev/null
done
sleep 1

sh "$MODDIR/bin/kvt.sh" off 2>/dev/null
# v7.1 减法: integrity-guard 已不再由 service.sh 启动(PIF/TEESimulator 的职责)。
# 老版本可能留下它的守护, 卸载时顺手清掉。
for p in $(for x in /proc/[0-9]*; do c=$(tr '\0' ' ' < $x/cmdline 2>/dev/null); case "$c" in *integrity-guard.sh*) echo "${x##*/}";; esac; done 2>/dev/null); do
  kill -9 "$p" 2>/dev/null
done

# v4.8: 用 kvt.sh 的清理函数彻底清 1603/1605/1608/1606(disable分支同一套)
sh "$MODDIR/bin/kvt.sh" localcn off 2>/dev/null
sh "$MODDIR/bin/kvt.sh" appclean 2>/dev/null
sh "$MODDIR/bin/kvt.sh" domclean 2>/dev/null
for tbl in 1603 1605 1606 1608; do
  for p in $(ip rule show 2>/dev/null | grep "lookup $tbl" | cut -d: -f1); do ip rule del pref "$p" 2>/dev/null; done
  for p in $(ip -6 rule show 2>/dev/null | grep "lookup $tbl" | cut -d: -f1); do ip -6 rule del pref "$p" 2>/dev/null; done
  ip route flush table "$tbl" 2>/dev/null
  ip -6 route flush table "$tbl" 2>/dev/null
done
# 域名定向: 撤掉 1604 表的 ip rule + 路由, 否则卸载后这些域名的流量会被
# 一个已经不存在的表接管(表现是"卸了模块反而某些网站打不开")
sh "$MODDIR/bin/kvt.sh" domclean 2>/dev/null
for p in $(ip rule show 2>/dev/null | grep "lookup 1604" | cut -d: -f1); do
  ip rule del pref "$p" 2>/dev/null
done
ip route flush table 1604 2>/dev/null
# 关键: 必须把 DNS 还原。dnat 模式下 53 被改送到 8.8.8.8,
# 模块卸载后 VPN 一旦关掉, DNS 就全断了(表现为"能连WiFi但上不了网")
sh "$MODDIR/bin/kvt.sh" dns off 2>/dev/null

# 兜底再删一遍 DNAT 规则(配置被改过时 dns off 可能拿不到目标地址)
for addr in 8.8.8.8:53 1.1.1.1:53 9.9.9.9:53; do
  i=0
  while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -p udp --dport 53 -j DNAT --to-destination "$addr" 2>/dev/null; do i=$((i+1)); done
  i=0
  while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -p tcp --dport 53 -j DNAT --to-destination "$addr" 2>/dev/null; do i=$((i+1)); done
done
i=0
while [ $i -lt 5 ] && ip6tables -t nat -D OUTPUT -p udp --dport 53 -j DNAT --to-destination "2001:4860:4860::8888" 2>/dev/null; do i=$((i+1)); done
# IPv6 DNS 的拒绝规则也要撤掉, 否则卸载后 v6 DNS 仍然被拦(部分 App 解析变慢/失败)
i=0
while [ $i -lt 5 ] && ip6tables -D OUTPUT -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do i=$((i+1)); done

# v4.3: 清理 fail-open / 开机保命链(否则卸载后 53 被永久 ACCEPT 残留)
for chain in KVT_FO KVT_BOOT; do
  i=0
  while [ $i -lt 5 ] && iptables -t nat -D OUTPUT -j "$chain" 2>/dev/null; do i=$((i+1)); done
  iptables -t nat -F "$chain" 2>/dev/null
  iptables -t nat -X "$chain" 2>/dev/null
done

rm -rf /data/adb/kvt-watch.lock
rm -f /data/adb/kvt.log /data/adb/kvt.state /data/adb/kvt-fallback.cache /data/adb/kvt.dnsup /data/adb/kvt.ytip /data/adb/kvt-cn4.batch /data/adb/kvt-cn6.batch

# v6.0: 清理DNS域名分流规则与二进制
iptables -t nat -S OUTPUT 2>/dev/null | grep 'REDIRECT.*5353' | while read -r _lr; do iptables -t nat -D ${_lr#-A } 2>/dev/null; done
iptables -t nat -S OUTPUT 2>/dev/null | grep '0x10000000' | grep RETURN | while read -r _lr; do iptables -t nat -D ${_lr#-A } 2>/dev/null; done
iptables -t mangle -S OUTPUT 2>/dev/null | grep '0x10000000' | while read -r _lr; do iptables -t mangle -D ${_lr#-A } 2>/dev/null; done
rm -rf /data/adb/kvt-chinadns.lock 2>/dev/null
