# DNS 管家（Phone DNS Manager / PDM）V3.2-rc11-slim

KernelSU 模块（模块 ID：`pdm-v32-skel`）。精简、低功耗、事件驱动的按应用分流与防 DNS 污染方案。

## 核心特性

- **按勾选应用分流**：仅勾选的 App 走 VPN（移动流量 / 普通 WiFi → 内核 VPN `table 52`；科学 WiFi → 旁路由 VPN 网关专用表 `9451`），未勾选的 App 默认直走本机真实网络。
- **科学 WiFi 与 VPN 网关**：连上 WiFi 后只需填入旁路由 VPN 网关（如 `192.168.5.2`），自动获取主网关并仅对勾选应用生效。
- **内核 VPN 自动切断与恢复**：连接科学 WiFi 时通过 Tailscale LocalAPI 自动切断 `shellscaled`（不修改 `ExitNodeID` 等原配置），离开、关闭或卸载时自动恢复。
- **自动防 DNS 污染**：
  - 保护期间自动临时关闭 `private_dns_mode=opportunistic`（防止 Android 16 升级到 DoT 853 绕过）；关闭或退出时自动还原。
  - 旁路由模式：自有 `pdm_dns` 链将 IPv4 UDP/53 DNAT 到旁路由 `53` 端口，`pdm_dns6` 拦截 IPv6 UDP/53。
  - 内核 VPN 模式：不干扰 `shellscaled_dns`，仅通过 `pdm_dns6` 拦截 `fe80::/10` UDP/53 绕过。
- **极简低功耗**：
  - C++17 守护进程（ARM64 约 685 KB，2 线程，内存约 4.4 MB）。
  - 纯 `poll(-1)` + `rtnetlink` 事件驱动，无定时轮询，空闲 CPU 占用为 0。
  - 内置 netlink 自身回声排空与 5 秒滑动窗口冷却保护，杜绝无限循环风暴。
  - 连续 UID 区间压缩（`9460` 规则从 ~950 条压缩至 ~46 条），切换迅速。
- **极简 WebUI**：
  - 状态页：运行状态、当前网络与出口、自动切断开关、「刷新状态 / 重新应用」。
  - 应用页：单一列表、中文应用名识别、已勾选置顶、勾选即自动保存（串行队列防冲突 + 失败回滚）。
  - 设置页：连上 WiFi 直接填写 VPN 网关添加/更新，已添加记录支持行内修改与删除。

## 目录结构

```
.
├── src/                C++17 守护进程源码（control / dataplane / vpn_cut / wifi / json）
├── core/               核心配置模型与头文件
├── bin/pdm-cli         Unix Socket 控制客户端（薄 Shell 入口）
├── module/             KernelSU 模块脚本模板（service / action / uninstall / module.prop.in）
├── webroot/            极简三页 WebUI（状态 / 应用 / 设置）+ 中文应用名映射
├── tests/              C++ 主机单元测试与 Node UI 合同测试
├── build-android.sh    Android NDK ARM64 编译脚本
├── build-host.sh       主机编译脚本
└── build-module.sh     KernelSU 模块 ZIP 打包脚本
```

## 测试与构建

```sh
# 1. UI 合同测试（Node）
node tests/ui_mock_test.js

# 2. Android ARM64 编译与打包（需 Android NDK）
sh build-android.sh
sh build-module.sh
```

产物生成在 `dist/pdm-v32-skel-V3.2-rc11-slim.zip`，在 KernelSU 管理器中刷入即可。

## 历史说明

本仓库早期版本为 Shell 架构的 `kernel-vpn-tether`（v7.41），仍可通过 Git 历史查看。
