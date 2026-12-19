# DNS 管家 V3.2 核心代码与交接包

日期：2026-12-18。基线为手机导出的 v2.0.0-rc7 (206)。

这是 **C++17 核心库源码 + 主机单元测试 + 接续开发交接资料**，不是可直接刷入 KernelSU 的模块。没有 Android NDK、真机或本机解析器二进制；因此没有伪造设备适配或声称完成实机防漏。原 RC7 保留用于参照，禁止将原基线直接当作新版安装。未写 UI、配置管理器、设备数据面适配器及安装脚本的新实现。没有实现 APP 专属域名/IP 例外，必须先验证真实归属、TTL 和共享 CDN 约束。新版设计采用可注入平台适配器，核心无外部依赖、无全局路由写命令、无后台轮询。

## 本包已经实现

- core.hpp/core.cpp：确定性按 APP+user+真实UID身份分类、共享UID冲突、家庭旁路由优先、通用指定节点、严格双栈判定、DNS归属和同一路径门槛；数据面差异计划及 DNS 通道复用集合。Unknown 不转换为成功。
- scheduler：一个阻塞调度器，150ms 合并、首事件400ms上限、硬断/Power/Integrity优先；取消旧token、合并被取消对象、最多一活动项与一待处理批；空闲无定时探测。
- FaultBudget：每真实故障代最多2次、总3秒截止；重复同代事件不能重开预算。
- transaction：唯一写者合同、持久guard在前、准备/核验/提交/回读/清理、过期放弃、失败保留保护、OFF精准清理。通过注入 Backend，不对测试主机写网络。
- coordinator：串行执行观察/决策/事务和可选 VPN 联动（可注入 VpnLinkBackend）；最新token才原子发布内存状态，UI读取不触发探测。
- netlink：真实只读 Linux RTNETLINK 事件接收，附 family/ifindex/table/protocol/prefix 等结构化线索、IPv4/v6地址/路由/规则/邻居订阅、截断/异常/丢失检测。事件是线索，不能替代设备事实。
- vpn_link：**根据用户最后新增需求**，可选自动切断标记 Wi-Fi 下的内核 VPN；严格前置安全证明、持久拥有权 lease、命令与ACK关联、退出可信Wi-Fi/明确异常/关闭功能后只恢复本模块切断过的VPN。默认关闭。非标记网络切换不重启VPN。
- host tests：测试用 Mock Backend/Observer/VpnLinkBackend 模拟状态，不执行手机命令。测试覆盖见 docs/交接文件。

## 构建

Linux 主机：进入本目录执行 make test；可选 make sanitize（ASan/UBSan，主机支持时）。CMakeLists 用于后续 Android NDK。编译目标为静态库 pdm_core，不是完整守护程序/安装包。开发 AI 必须把真实 Android adapter 接上才能生成可装包。

从交接文件开始阅读：docs/交接文件.md。若与 reference 中早期 V3.2 的“绝不切断VPN”冲突，以交接第1节的用户最新明确授权为唯一例外；其他旧约束仍适用。测试结果见 docs/测试报告.txt（自动生成）。
