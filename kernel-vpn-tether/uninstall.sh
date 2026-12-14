#!/system/bin/sh
# 卸载时结束守护并还原全部规则
MODDIR=${0%/*}

# v4.8: 先打 remove 标记, 让 dns-lifeline/watchdog 自查退出(否则卸载后每2秒重建KVT_FO)
touch "$MODDIR/remove" 2>/dev/null
# 杀掉所有辅助进程(只认本模块目录, 不误杀别的模块)
# v7.39 修: 旧版只匹配 `sh .../bin/*`, 于是二进制 chinadns-ng 不被杀 → 卸载后仍占 5353,
#   模块重装时新实例绑不上端口 → DNS 全挂。现在脚本和二进制一起匹配。
for p in $(for x in /proc/[0-9]*; do c=$(tr '\0' ' ' < $x/cmdline 2>/dev/null); case "$c" in *"/data/adb/modules/kernel-vpn-tether/bin/"*) echo "${x##*/}";; esac; done 2>/dev/null); do
  kill -9 "$p" 2>/dev/null
done
sleep 1

sh "$MODDIR/bin/kvt.sh" off 2>/dev/null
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

# v7.39: 不依赖 kvt.sh 是否还能跑, 显式还原系统 DNS 设置并卸载 hosts
settings put global private_dns_mode opportunistic 2>/dev/null
settings put global private_dns_specifier "" 2>/dev/null
umount /system/etc/hosts 2>/dev/null

# v7.39: 状态/锁/缓存全部删干净。旧版只删 watch.lock 和几个文件, 留下 conf/stat/failopen
#   与 lifeline/watchdog/chinadns/dom 四个锁 → 重装后行为不可预测。
rm -rf /data/adb/kvt-watch.lock /data/adb/kvt-watchdog.lock /data/adb/kvt-lifeline.lock \
       /data/adb/kvt-chinadns.lock /data/adb/kvt-dom.lock 2>/dev/null
rm -f /data/adb/kvt.conf /data/adb/kvt.stat /data/adb/kvt.failopen /data/adb/kvt.state \
      /data/adb/kvt.log /data/adb/kvt-guard.log /data/adb/kvt.dnsup /data/adb/kvt.ytip \
      /data/adb/kvt-fallback.cache /data/adb/kvt-native-wifi.cache /data/adb/kvt-wifi-pref.cache \
      /data/adb/kvt-domcidr.cache /data/adb/kvt-dom.status /data/adb/kvt-apps.status \
      /data/adb/kvt-dlslast.probe /data/adb/kvt.abroad /data/adb/kvt-cn4.batch /data/adb/kvt-cn6.batch \
      /data/adb/kvt-lp.* /data/adb/kvt-lp6.* 2>/dev/null

# v6.0: 清理DNS域名分流规则与二进制
iptables -t nat -S OUTPUT 2>/dev/null | grep 'REDIRECT.*5353' | while read -r _lr; do iptables -t nat -D ${_lr#-A } 2>/dev/null; done
iptables -t nat -S OUTPUT 2>/dev/null | grep '0x10000000' | grep RETURN | while read -r _lr; do iptables -t nat -D ${_lr#-A } 2>/dev/null; done
iptables -t mangle -S OUTPUT 2>/dev/null | grep '0x10000000' | while read -r _lr; do iptables -t mangle -D ${_lr#-A } 2>/dev/null; done
rm -rf /data/adb/kvt-chinadns.lock 2>/dev/null

# v7.39 卸载自检: 把残留写进日志, 下次不用靠猜
_rej=$(ip6tables -w 1 -S OUTPUT 2>/dev/null | grep -c -- '--dport 53 -j REJECT')
_nat=$(iptables -w 1 -t nat -S OUTPUT 2>/dev/null | grep -cE -- '5353|KVT_FO|KVT_BOOT')
_cnp=""
for _p in $(pidof chinadns-ng 2>/dev/null); do
  tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -q 'kernel-vpn-tether/bin/' && _cnp="$_cnp $_p"
done
printf '%s 卸载自检: v6_reject=%s nat_dns=%s chinadns_pid=%s private_dns=%s\n' \
  "$(date '+%m-%d %H:%M:%S')" "${_rej:-?}" "${_nat:-?}" "${_cnp:-none}" \
  "$(settings get global private_dns_mode 2>/dev/null)" >> /data/adb/kvt-uninstall.log 2>/dev/null
