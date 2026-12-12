# 手机DNS管理（Phone DNS Manager）v7.38

KernelSU 模块。让手机在国内/出国、WiFi/流量、三内核 VPN 之间切换时，DNS 与分流自动跟随、不中断、不被污染。

## 它能做什么
- **三内核自适应**：V2Ray / NetProxy / Tailscale 谁在跑用谁，切换自动跟随，不形成环路。同一时间只用一个内核（不做多隧道仲裁）。内核优先级 `tailscale0 netproxy xraytun0`，可由 `kvt.conf` 的 `CORES=` 覆盖。
- **DNS 防污染**：全机 53 → chinadns-ng(5353)，国内域名走 119.29.29.29 拿国内 IP，国外域名走干净上游（DoT 经当前隧道），保护 Facebook / X / VPS 的 IP 不被污染。
- **国内直连**：国内网站和 App 走本地网络，不绕 VPN，速度快。
- **按 App 直连**：白名单 App 按 UID 走策略路由（表 1605），出口跟着物理网卡走；UID 运行时解析、不缓存。
- **蜂窝直连（保底）**：按应用 / 按域名把指定流量走手机卡，不带 VPN。
- **出国智能模式**：换国外卡后本地直接上网（当地无墙），只有访问家里内网才精确走 Tailscale。
- **智能网络恢复**：切网自动重建、DNS 污染自动修复、VPN/依赖崩溃自动降级（fail-open）、隧道持续不可用时自动切原生网络。
- **关 VPN 时 WiFi 优先**：先轻量校验 WiFi 真能上网（网关 + 外网锚点，结果缓存 10 秒），能用走 WiFi，不能用才走蜂窝。
- **安全底线**：在模块管理器里关闭/卸载模块后，完全交还原生上网，无残留规则或进程。

## 安装
1. 在 KernelSU 管理器里安装本模块并重启。
2. 打开模块 WebUI，顶部「一键修复网络」可随时自救。
3. 核心开关保持：智能分流开、DNS 防污染开、内核 VPN 模式=自动。

## 目录结构
```
kernel-vpn-tether/
├── module.prop            模块描述与版本
├── service.sh             开机启动链（主守护 / DNS生命线 / 看门狗 / chinadns-guard）
├── action.sh              管理器「操作」按钮
├── uninstall.sh           卸载清理
├── bin/
│   ├── kvt.sh             主脚本（分流 / 路由 / DNS / 智能回退 / 自愈）
│   ├── chinadns-guard.sh  chinadns-ng 启动与 DNS 劫持规则
│   ├── dns-lifeline.sh    DNS 生命线（chinadns 挂了兜底）
│   ├── watchdog.sh        看门狗（守护心跳超时则重拉）
│   ├── kvt-guard.sh       守门（只读检测历史硬约束违约，仅告警不改行为）
│   ├── kvt-web            WebUI 后端
│   ├── hosts-update.sh    DoH 查询国外域名真实 IP 生成 hosts
│   └── update-lists.sh    国内 IP 段列表更新
├── webroot/               WebUI 前端
└── system/                随模块挂载的系统文件
```

## 运行期关键文件
| 路径 | 作用 |
|---|---|
| `/data/adb/kvt.conf` | 用户配置（模式 / 内核 / 开关） |
| `/data/adb/kvt-apps.conf` | 按 App 直连白名单 |
| `/data/adb/kvt-domains.conf` | 域名定向（域名=通道） |
| `/data/adb/kvt.stat` | 状态快照（vpn/core/up/fo/ts 心跳） |
| `/data/adb/kvt.log` | 运行日志 |
| `/data/adb/kvt-guard.log` | 守门告警日志 |
| `/data/adb/kvt-fallback.cache` | 智能回退缓存（TTL 600 秒，超时自动清理） |

策略路由表：`1602` 回退 / `1603` 国内直连 / `1604` 域名定向 / `1605` 按 App 直连 / `1606` 原生网络 / `52` 隧道。

## 版本历史
- **v7.38（代码清理）**：移除 5 个从未被调用的死函数（full_restore / nat_fo_pos / sim_rebuild_cache / dns_chains_cleanup / nat_appdns_pos）、appdns_add 中 return 0 之后永不执行的旧实现、已从启动链移除的 integrity-guard 守护（Play Integrity 属 PIF/TEESimulator 职责，历史上有临时文件风险）；清理 15 个历史备份与旧版前端文件；修正指向已弃用前端的注释及卸载脚本中清理已消失守护的兼容段。模块目录由 37 个文件精简到 24 个，功能与分流逻辑不变。
- **v7.37**：三内核优先级改为 Tailscale 优先；关 VPN（off 模式）时出口改为 **WiFi 优先 + 轻量联网校验**（结果缓存 10 秒）；auto 模式下**隧道持续不可用自动切原生网络**（VPN 挂了本机仍能上网）；智能回退缓存 TTL 由 3600 秒降到 600 秒，僵尸回退项自动清理；**域名定向锁残留自愈**（锁目录 mtime 超 180 秒判为残留并强拆，修复"残留锁导致域名定向永不重建"）；修复 `dns-lifeline.sh` 中 16 处 `2>\/dev\/null` 转义损坏与 `continue` 后不可达代码；新增 `kvt-guard.sh` 守门脚本。
- v7.36：USB 共享开关拉起系统设置页 + 如实显示共享口状态。
- v7.35：域名定向周期刷新，保加速有效。
- v7.34：补 IPv6 回退、排除国内 IP 误回退；白名单 App 的国外域名预定向到 VPN，避免首次握手超时。
- v7.33：白名单 App 回退机制改用 uidrange 策略路由。
- v7.31：修开 WiFi 后 VPN 自动切换触发全量拆链。
- v7.30：新增 USB 网络共享开关。
- v7.29：修拔插 USB 数据线触发全量拆链。
- v7.27：修开 VPN 后国内 App 被强制塞进隧道。
- v7.2：加固智能分流与智能恢复（切网 netId 指纹修复、切网强制探测、DNS 干净判据收紧），页面精简。
- v7.1：功能减法（删死代码/无关的 Play Integrity 守护）、native_on 回家段修复、守护降频。
- v7.0：出口判定重写、DNS 三内核通用、出国模式、蜂窝直连、关闭完全还原生、界面重做。

> 内部模块 id 仍为 `kernel-vpn-tether`（历史路径，改动会导致老用户配置失配），显示名统一为「手机DNS管理」。

## 已知边界
- 升级 `shellscaled`（Tailscale 内核模块）后，新版开机后端可能停在 `NoState`，需手动执行一次：
  `tailscale up --accept-dns --exit-node=<出口IP> --netfilter-mode=off --exit-node-allow-lan-access`。
  这不是账号掉登录，状态文件完好，别去重新授权。
- 模块备份**不要**放进 `/data/adb/modules/`，否则 KSU 会把它当第二个同名模块扫描，列表 key 重复导致管理器崩溃。备份统一放 `/data/adb/kvt-backup-<时间戳>/`。
