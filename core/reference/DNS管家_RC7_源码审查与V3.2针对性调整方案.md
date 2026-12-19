# DNS 管家｜RC7 现有源码审查与 V3.2 针对性调整方案

**2026-12-18｜交给编程 AI 的实施补充及验收清单**

## 0. 开发结论

结合本次实际收到的手机 RC7 源码和《DNS管家_V3.2_最终统一开发实施与验收规范.md》执行。本文件提供针对现有文件的改动方向和缺陷追溯；V3.2 的安全约束及详细验收继续适用。旧版 README 和实现注释不能作为新版需求。

**建议保留模块外壳、经过验证的解析器基础和阻塞式事件思想，重写核心策略、应用归属、双栈数据面、DNS归属及生命周期事务。不要继续在旧四态状态机和全局智能分流上打补丁。** 现有 Shell 和 WebUI 不需要全部重新编译。仅在无法满足事件完整性、归属和持续防漏时，编译模块专属最小 arm64 native 组件；不重编内核、不重编外部 VPN。先做设备能力验证再确定实现，不凭设计宣称安全。

唯一范围：只改 phone-dns-manager 及明确归其所有的资源。禁止改其他 KernelSU 模块、Tailscale/Shellscaled、Magic V2Ray、内核、软路由配置、全局 Android DNS 或 IPv6 开关。用户自行保持 VPN 常开、选择节点。本模块只观察，不控制 VPN。家庭网关自身无法证明防回落时，不认定为严格安全出口。

优先实施 P0 安全约束，再 P1 稳定低占用，最后 P2 UI。不要先更新 UI 让用户误以为旧数据面已安全。

## 1. 审查对象与限制

- 用户提供 dns.zip：106710 bytes，ZIP CRC 全通过，SHA256 7752f76547574b3602fcf8804cc3cf7b836d32037f6ef2fd3024bdc379f6bdf0。
- README 记录真机提取时间 2026-12-18 22:20，phone-dns-manager v2.0.0-rc7 / versionCode 206；26 个模块文件加 README 和附录设计文档。
- 审查文件：bin、lib、webroot、service.sh、action.sh、uninstall.sh、module.prop；下文行号均指收到的 RC7 原文件。
- 主机 Shell sh -n、node --check 对脚本及前端通过；china-v4.txt 的 SHA256 与源码校验值一致，共 4138 条。这并不证明 Android mksh、权限、实际路由和防火墙正确。
- ZIP 明确未包含 chinadns-ng（585KB）、dnsproxy（约11MB）、许可证和历史备份；未包含 /data/adb/pdm 实际配置、运行状态与实时规则，因此不知道现在具体选中了哪些 APP、具体泄漏是否已真实发生。
- 本次只做静态审查，未在手机运行或安装，未修改任何原始源码。性能指标及防漏必须真机验证。

## 2. 源码缺陷清单：P0 为阻止发布，P1 为稳定与功耗，P2 为 UI

| 编号 | 源码位置 | 静态审查问题与可能后果 | 处理 |
|---|---|---|---|
| F01 P0 | lib/policy.sh:40–109,265–296；bin/pdm-ctl:103–123 | 会实际执行 tailscale down/up；即便 UI 称内核 VPN 常开，匹配家庭网关仍可能切断。重连只比较 dev，同 wlan0 的 WiFi→WiFi 不识别；首次启动也可能主动执行。将 CLI 报错解析再 sh -c 执行，增加不必要的 root 执行面。 | 删除 cut/restore/reconnect、VPN 写命令和相关开关；OFF 也不得 restore，只读订阅。 |
| F02 P0 | lib/dns.sh:44–52,66–98；lib/policy.sh:237–245,348–357 | IPv4/IPv6 OUTPUT TCP/UDP53 重定向没有勾选范围（仅部分 root 国内上游例外），全机 DNS 接管；失败撤 NAT 后回系统 DNS。NAT 成为第一条就被当作健康，并不查链内容。 | 证明系统 resolver 原始归属，保护入口及上游同授权出口，未选原生 DNS；严格归属不支持则不发布保护承诺。 |
| F03 P0 | lib/firewall.sh:35–52；lib/policy.sh:190–217,227–234,297–304 | PDM_V6_BLOCK 全机 OUTPUT 无 UID 约束，放行整个 fc00::/7 等网段；影响未勾选 APP，不能证明保护 DNS、私网路径。P3 有分支撤掉 IPv6 保护。 | 保护组双栈终止与独立 guard，未选本地 IPv6；不靠全局链。 |
| F04 P0 | lib/apps.sh:134–185；lib/firewall.sh:210–220,286–321 | VPN 规则仅 IPv4，约束部分 fwmark；无法确认出口时跳过该 APP，但 has_vpn 已置1，仍可能写 1616 default 本地。取消最后一个 vpn 模式没有对应删除 default。未选可能被全局 VPN 截获，已选可能回落本地。 | 删除公共 1616 路由分流，按真实身份/路径明确两态，保护绝不 fall through。 |
| F05 P0 | lib/home.sh:35–87；lib/policy.sh:174–183,259–279 | 指定节点不匹配调用 home_clear 撤保护，P3 也清除。仅 UU、一个主用户 UID、仅 v4 lookup52；未证明节点切换期间约束，另设 DSCP；家庭上游改全局 TRUST_DNS。 | 删除业务 APP 专项和 DSCP；通用授权节点锁定，未匹配就保持保护约束，家庭 DNS仅对应组。 |
| F06 P0 | lib/firewall.sh:91–111,274–283；lib/apps.sh:140–144；bin/iprt:9–17 | 直接 flush 1615/1617，先清再检查非本模块路由；按 pref9480 删任何规则；iprt 私有挂载设置失败未检查仍 mount /etc（注释记录历史挂载污染）。 | 先核查归属，精确增删独占对象；不全表 flush、不按 pref 笼统删除、不污染宿主挂载。 |
| F07 P0 | lib/policy.sh:258–395；bin/reconcile.sh:12–49；lib/apps.sh:40–65 | 先删后建、写失败或 stale 返回可能处于半提交；部分错误只写日志仍写成功指纹。没有 smart.owner 就直接通过回摆检测；计数一致不表示 UID/目标/双栈规则一致。 | 持续 guard、单写者、代际检查、差异提交、真实核验；失败绝不报告成功。 |
| F08 P0 | bin/event-loop.sh:101–142 | monitor EOF 多次后撤接管；任何 wlan/default 等文字重置 crash-stop，反复无关事件可能重开故障预算；外部删除 9400–9489 的规则也被忽略。 | 真实故障代限流，ACK/外部变化区分，丢事件一次重同步；保持 guard，不恢复不安全路径。 |
| F09 P1 | lib/probe.sh:4–37,89–135,151–195 | 解析 dumpsys 文本及接口前缀，仅识别有 v4 default 的物理网；v6 只测固定 uid10000；VPN路由/进程存在并非可用。ping 未绑定候选网络且可能绕错路，网关通≠后端安全；失败仍保留旧网关变量。 | 精确 Network/ifindex/下一跳/地址族证据；每个实际路径、应用和解析器独立确认。 |
| F10 P1 | bin/event-loop.sh:82–99,156–170；lib/dns.sh:197–275；lib/policy.sh:336–358 | FIFO 空闲阻塞正确，但250ms+256次 read 等待并非绝对上限；90s worker、重复主动 DNS 查询/备用启动放大中断。国内 A 查询成功未证实当前安全上游。 | 绝对 deadline、按对象 dirty、有限故障代确认；有效解析器复用，切换不重启；硬断优先。 |
| F11 P1 | lib/apps.sh:66–78,81–132；bin/pdm-ctl:261–326；lib/firewall.sh:126–148 | 微信、QQ、UU 特殊 auto；按国外包名前缀自动写名单，取消后可能再加入；双清单含义冲突；按 packages.list 和数据目录猜用户 UID，无法证明共享/隔离身份。 | 唯一显式选择、package+user 真实映射，安装卸载/用户事件；共享 UID 分组或拒绝冲突。 |
| F12 P1 | lib/apps.sh:81–108；lib/dns.sh:139–177 | 全局域名 /32 只取首个 A，无 TTL/AAAA/CNAME 完整处理，共享 CDN 会影响其他域名/APP；force重解析。 | 移除全局路由，按选中APP真正可证归属的显式例外；不支持仅保留未启用配置。 |
| F13 P1 | bin/event-loop.sh:14–29,37–64,147–152；lib/dns.sh:179–195；bin/power.sh:12–80 | 宽泛 monitor/watch-ipn 文本回收陈旧 PID；OFF 等 worker 可能超过50s；ready仅监听就绪，inotifyD 缺退出恢复；IPN 仅 HOME_PIN 时观察。 | PID+startTime+明确归属；同协调器停止、取消旧任务；覆盖实际 VPN 状态与关键事件。 |
| F14 P1 | lib/common.sh:185–212；bin/pdm-ctl:33–96,261–300；webroot/app.js:199–220 | status每次重复 dumpsys/iptables、读4138路由，并混合新探测和旧状态；apps-state只给意图，无 active_uids，前端默认1虚报生效数；grep -c 无匹配再 echo0 可能产生非法JSON数字。 | 一致代快照，真实状态、rev/operationId；缺字段 UNKNOWN，不默认成功。 |
| F15 P2 | webroot/index.html:29–49,59–115,131–136；webroot/app.js:304–332；bin/pdm-ctl:170–254 | 五页、两个网关入口、两套 VPN 开关、四类 APP、全局域名/UU 专区；家庭加密DNS描述与 UDP15353/回退实现不一致。wifi-vpn 按 SSID覆盖，清标记后未 return 继续验证“-”报错；wifi-del 不联动 gw-map。 | 三页、统一 WiFi profile 与事务、删重复开关和特殊区；不宣称假生效。 |

以上结论是源码可见缺陷和风险，触发条件与现象需真机验证。

## 3. 当前源码与用户最关心问题

### 3.1 微信、QQ、未勾选 APP

RC7 不能保证未勾选的微信和 QQ 不走 VPN。app_mode 对三款 APP 给 auto 默认；公共 9590 匹配普通 UID；国内 v4 按 1616 指向物理网络；国外 v4 是否直连取决于当前 1616 default、残留、系统及外部 VPN 规则，DNS 和 v6 又是全局处理。没有实际配置，不能确认当前这两款 APP 的路径。

新版不保留微信、QQ、UU 特殊默认或自动勾选；统一按手动选择。未选原生 DNS、数据 v4/v6 都实际本地。如果外部全局 VPN 自身抢路由，须有经过验证的限定普通 APP 分流而非只删 PDM rule。Lockdown 冲突时报告不支持，不绕过系统安全策略。共享 UID 无法分别选择时必须提示。

### 3.2 IPv6 与 SIM，绝对重点

家庭 xiuche 旁路由不支持 IPv6，手机仍可能从 SIM、主路由或其他网络取得 IPv6/DNS。旧全局屏蔽部分状态存在，但不证明保护范围/系统代发查询归属，亦伤害未选 APP。

| 场景 | 勾选保护组 | 未勾选 |
|---|---|---|
| 已验证家庭旁路由 192.168.5.2，仅IPv4 | IPv4数据、DNS上游均经已验证旁路由；保护公网 IPv6 终止，禁止回 SIM | 主路由192.168.5.1/Android原生本地IPv4、IPv6、DNS |
| 家庭旁路由故障 | 非锁定组可转已验证手机VPN；都不可用则保护阻断 | 本地不受影响 |
| 普通 WiFi/SIM | 已验证手机VPN；IPv6未验证按IPv4-only | 实际本地双栈 |
| VPN双栈独立验证 | 同批准VPN v4/v6/DNS | 本地双栈 |
| VPN/路由失效、事件还未到 | 已存在的内核数据面约束阻止不安全回落 | 不受连带影响 |
| OFF/国外模式ON | 撤销PDM约束、外部VPN按自身配置运行 | 同左 |

不全局禁用 IPv6、sysctl、RA/SLAAC/DHCPv6、SIM IPv6 或 Private DNS；不以过滤 AAAA 替代防漏。合法 VPN 外层 IPv6 加密承载不是 APP 明文泄漏。保护范围覆盖解析器、系统代发、DoT/DoH/DoQ、bootstrap、IPv6字面IP、已有连接、DNS64/NAT64/CLAT、双SIM。家庭两网关共用 wlan，必须按真实下一跳/网关侧证据验证，不仅接口名。家中软路由自身防回落是独立前提，手机不能凭 ping 保证。

### 3.3 合法家庭 Tailscale 出口

删除 UU 专项，采用通用 pinnedExit。用户自行选择家里可信节点，模块只读验证其稳定身份和安全出口；不匹配/失效时保持保护限制，不自动转其他节点、旁路由或当地网络。DNS 仅对应保护组且同授权隧道。若仅表52存在而无法证明节点变化期间数据面仍然约束，严格节点锁定不支持，不能假称已生效。

该机制只支持合法家庭网络访问；不能隐藏 APP 可读的 WiFi、SIM、定位等信息，不能保证地区/订阅判定。删除 DSCP/业务 APP 特殊路由。国外仍要使用家庭隧道时，总开关ON、国外模式OFF；国外模式为完全旁路 PDM，不藏例外。

## 4. 逐文件变更表

| 现有文件 | 处理 | 实施职责 |
|---|---|---|
| module.prop | 保留改描述版本 | 保留 ID，删除旧公共IP分流描述；描述真实能力 |
| service.sh, action.sh, uninstall.sh | 精简重写 | 唯一启动退出；仅订阅、初始事实/提交一次；返回真实完成；卸载精确清理 |
| bin/event-loop.sh, reconcile.sh, power.sh, settings-event.sh | 合并协调器 pdmd | 复用可靠阻塞监听或最小native；OFF与普通提交同写者；取消旧worker；无周期检查 |
| bin/pdm-ctl | 大幅缩减 | 配置/状态/应用/操作查询/诊断/备份；旧接口仅兼容转发或废弃；禁止直接写网络或操作VPN |
| bin/iprt | 验证后替换 | 优先系统原生数字table或RTNETLINK；如必须隔离挂载则确认private后才操作，绝不能污染宿主；避免每query重新unshare |
| lib/common.sh | 精简保留 | 私有目录、输入校验、原子配置、限额日志、精确进程身份；单一revision/所有权 |
| lib/probe.sh | 重写 | 分对象只读事实适配，真实网络/UID/VPN/能力；按事件最小查询 |
| lib/policy.sh | 重写纯决策 | mode OFF/BYPASS/ON，路径计划；无直接写网络/调外部命令 |
| lib/firewall.sh, apps.sh | 重写合并数据面 | 应用真实身份集合、路径共享、v4/v6终止+独立guard、原子差量、明确排除关键系统与VPN承载 |
| lib/dns.sh | 重写归属绑定 | 复用解析器/证书验证；删除全局53 NAT、全root UID改路、failopen、重复公网探测 |
| lib/home.sh, play.sh | 从运行路径删除 | 通用授权出口能力集成policy；无业务APP特例 |
| china-v4.txt 4138条、chnlist.txt、play.txt及旧全局域名数据 | 归档 | 不再加载公共大表或旧路由，只有明确授权例外才迁移 |
| webroot/index.html, app.js, style.css | 3页重做 | 保留本地静态技术栈和 textContent 等安全思想；单一状态与操作接口 |
| appnames.js, icon.svg | 保留可用部分 | 静态名称只展示，不参与策略；优先实际包管理器名称 |

## 5. 推荐最小架构

保留模块外壳、一个控制面常驻协调器、必要阻塞事件源、按需最少受保护解析器（能验证现有VPN DNS归属则不重复代理）；CLI/UI短生命周期。不要为每层新增常驻进程，不引入Python/Node/大型Java运行时，不增加watchdog。Shell达到要求就复用；若无法可靠处理事件、取消、归属等，才用NDK/arm64最小native，提交源码/版本/构建/license/hash。

三种数据：config（用户选择/授权/rev）；facts（各对象真实证据及epoch，内存）；applied（实际已提交规则、证据、最小owned持久记录）。一个纯 decide，一个唯一 apply 写者。不要各自写三份指纹。

执行合同：
1. 先订阅真实事件，再读初始事实；订阅与读取竞态/溢出重同步受影响对象。
2. 事件归一成 config、identity、uplink、VPN/exit、DNS/route、source-loss、hard-loss、manual。按需只读相关 facts。
3. 比 semanticKey 和 capabilityEpoch；无实质变化为 NOOP，不探测不写规则。
4. 纯决策返回 desiredPlan/变化对象/需验证能力；旧安全路径有效可保留；硬断通过已有数据面守卫保护。
5. 真实候选变化才确认，token含配置rev、identity/path/ownership epoch；过期结果丢弃、不可写或公布。
6. guard下准备候选、提交差量、核验精确对象，发布一致状态；失败保持可证阻断或 UNKNOWN，不宣称成功。
7. 回到阻塞 I/O。无事件无主动检测。

反例：仅把90s改3s、在旧全局链随意加 UID 过滤或 ping 改成短周期均不能解决根本问题。

## 6. 真实触发、防抖与限定确认

RC7 阻塞 FIFO 是合理基础，不等于用户禁止的轮询。禁止每秒 ping、curl、dumpsys/pm、刷新状态、循环读日志、定时重建规则；正常服务等待DNS请求和阻塞等事件允许。

| 真实事件 | 读取/确认范围 | 动作 |
|---|---|---|
| WiFi连接、丢失、默认网络变化、地址/路由/邻居变化 | netId/ifindex/有效协议族、下一跳、网络验证条件；不只看接口名 | 同事实 NOOP；真实变化最小提交 |
| VPN/exit状态或身份变化 | VPN路径和稳定节点，IPN订阅不局限单APP pin | 立即作废失效证据，保持guard，必要时改批准路径 |
| 双SIM切换/默认数据网变化 | 活跃数据订阅、Network对象 | 更新物理路径；MCC/漫游不自动撤保护 |
| 安装/卸载、用户/工作资料变化 | 受影响 package+user→UID/group | 增量修复；防UID复用；不每切网扫描应用 |
| Private DNS/lockdown/平台配置变化 | 真正受影响的DNS/数据能力 | 不绕过、不改全局配置 |
| 外部规则删除/冲突、事件源EOF/溢出 | 精确自有对象、一次相关重同步 | 维持guard，有限恢复，失败锁存 |
| DNS真实子进程exit/请求失败/可证恢复 | 进程身份和失败类型/当代上游 | 有限恢复，NXDOMAIN不是故障 |
| 用户操作 | 对应rev/对象 | 同一事务；OFF优先；诊断显式且一次 |

V3.2建议初值（非实测）：普通事件120–150ms合并、首次事件起绝对400ms截止；硬断/OFF不等普通合并；软异常一次300–600ms窗口；每候选每故障代最多2次、单次0.5–1s、总目标2–3s（有限并行）；禁止失败后自动重复。完整规则/包列表只初始、真实丢事件/冲突、手动诊断；常态按对象查差量及必须核验对象。

faultKey 采用真实授权出口身份、path epoch、实际能力缺口、解析器退出代。重复 link/default 文字、UI读取、自己提交ACK不重置故障预算；独立真实恢复、路径变化、配置修正或手动重试才开新代。订阅失效一次重同步，无法恢复标明监听异常，保护组保持约束；没有远端实际事件时不能承诺自动恢复。单次超时可用于本次事务，不产生下一周期。

先验证 Android16/KernelSU 是否能可靠接收 Network、包/用户、netlink、现有 VPN watch-ipn。若现有 monitor/inotifyd 不能完整接收关键事件，用最小可信适配，不能假定 API 可用。用真实版本字段解析，不靠日志关键词；Shell只有在绝对截止、取消、子进程归属及溢出重同步可靠时保留。

## 7. 双栈及 DNS：开工必做能力矩阵

**禁止先写 iptables owner UID 过滤就宣称按APP隔离所有DNS。** 系统 DNSResolver 代发、FWMark、显式 bind、共享/isolated/sandbox UID 使外发 socket 身份未必等于 APP。需要以下真机证据：

1. package+user 精确身份及生命周期；区分关键系统、模块解析器、外部VPN和承载、普通APP、共享UID。授权前/卸载后UID复用竞态不可忽略。
2. 实测 IPv4/IPv6 路由优先级、fwmark mask、外部VPN表、显式选网、lockdown；不能硬写52/1615等即认为专属。
3. 证明未选普通APP v4/v6/原生DNS均真实本地，若外部全局VPN接管，必要本地分类只限确认的普通身份，且遵循系统安全限制。
4. 已选 APP 的路径须同时具有策略查找终止和独立数据守卫；失去路由、已开socket、协调器异常、切网尚未通知都不能走不安全兜底。外部任意清空规则等超出单模块控制的场景标明边界；不能证明持续guard则不发布严格模式。
5. 验证 Android 原生 getaddrinfo/DNSResolver 查询原始APP归属；有可信按网络/身份隔离能力才采用，无法阻断系统代发DNS泄漏则 UNKNOWN/不支持。不能回旧全局53重定向。
6. 模块解析器独立可证明归属/绑定，53、加密上游、bootstrap、IP字面地址、备用、回环入口都满足同安全路径；不能改所有root流量。未选不得借受保护入口绕路。
7. 家庭旁路由后端防回落、网关实际出口、指定节点持续身份分别证明，ping/公网IP/进程活着不单独构成证据。
8. 验证 v4-only、双栈、IPv6-only蜂窝、DNS64/NAT64/CLAT、已有连接、透明代理、双SIM，必要 ND/ICMPv6 和合法外层VPN承载不受影响。

逻辑数据面：EXCLUDED系统/VPN/承载、DIRECT未选、PROTECTED已选；同有效策略共享路径及 guard，必要时精确例外；规则数按路径组及真实身份增长，不加载旧国内大表。不为所有系统UID设置默认路径。域名例外必须证明 APP归属和TTL边界，否则不启用；不新增共享CDN公共/32路由。

解析器选型：本包未包含 chinadns-ng/dnsproxy，先取得真实版本/hash/ABI/命令行/许可证及绑定能力，按需使用一个通过测试的引擎；优先保持进程缓存，切换仅更新可证绑定/过时会话，不能保留不安全连接。旧国内三DNS原样备份；默认保护组上游同安全出口，不把历史公网明文国内DNS当兜底。TLS证书验证保留、bootstrap禁止未授权物理DNS、故障仅同授权路径备用或安全阻断。禁止 system_failopen。正常DNS请求失败可提供实际事件，不新增轮询。若无法证明系统代理原始归属，停止严格模式发布并说明缺口。

## 8. 提交、迁移和退出

事务顺序：
- 读取唯一配置代/身份和现有约束；新增勾选先确保保护后放行，取消由用户明确请求的本地计划接续后撤保护。
- 保持持续guard，若转IPv4-only先收紧v6；准备候选路径与 DNS绑定，保留仍安全旧路径。禁止先删guard或把空路由lookup落到系统。
- 最小journal记录每个精确owned对象（族/pref/selector/table/规则/代及归属）；先查冲突，写入核对ACK及内容，过期停止。多表/双栈提交并不天然原子，使用guard覆盖间隙。
- 真正核验后发布appliedRev、状态；失败回仍安全的旧路径或保护阻断，无法核验UNKNOWN。
- OFF/卸载优先：取消旧任务、精确清自有规则/进程/DNS、验证无残留后停监听。禁止切换VPN或执行旧restore，超时不假称完成，不强删归属不明资源。

迁移：
- 先预览、备份旧配置；实际设备名单没收到，不猜选中项。app-modes.txt 与 direct-apps.txt 交集提议显式vpn且身份有效APP；auto/direct/system/孤立记录和自动加入历史项待用户确认。
- home-wifi/gw-map原子合并为SSID+BSSID+主/旁网关profile；家庭v6默认off，经验证的设置应保留。禁止按SSID硬覆盖。
- home-exit.id/home-resolver 为待验证的通用节点/上游；全局域名/国内IP表归档。旧cut/restore不迁移运行功能、不触动VPN。
- 迁移时按证明的旧归属精确撤旧链和规则，核验4138表与全局DNS hook不再运行。发现冲突停止，不直接调用有flush风险的旧清理函数。
- 配置一个原子schema/rev，默认保守未启用新数据面，预检通过和用户确认才启用；可重入，操作ID去重，恢复先预览/核验。恢复到旧版本不等于恢复安全。

## 9. UI：直接实现三个页面

使用本地 HTML/CSS/JS，深浅主题、移动端适配，底部「状态 / 应用 / 设置」。总开关易找，国外模式为完全退出PDM，不控制VPN。不要UU、微信、QQ专页。

### 状态（默认）
- 顶部 DNS 管家 + 总开关。
- 单一主状态：保护生效 / 切换中 / 已阻断 / 无法验证 / 已停用。
- 显示当前 WiFi/蜂窝、内核VPN真实只读状态、已选应用实际路径（旁路由/手机VPN/指定家庭出口/无）、DNS状态、保护IPv6（v4-only/双栈/阻断/未知）、未选本地(已验证/未知)、已选 N/实际生效 M。
- 国外模式、刷新状态、重新应用、标记当前WiFi快捷入口（符合条件才显示）。
- 最近实际状态更新时间、故障原因可展开；不将监听ready当保护通过；OFF如外部VPN仍开，照实显示。
- 家庭旁路由专属安全性证据不充分，明确“未经验证”而非绿灯。

### 应用
- 唯一勾选列表：勾选VPN，取消本地；搜索名称/包名，已选优先、数量及当前生效状态。
- 行可含实际用户/工作资料区分、包名、checkbox、保护/阻断/未知/本地；共享UID、关键系统服务限制明确，不假装可选。
- 批量勾选一次提交；不每个点击触发多次pm/iptables/dumpsys。应用列表只初次打开、真实安装变化、手动刷新时读取。
- 高级折叠仅对已选APP：通用指定可信出口、显式域名/IP例外（能力验证才开放）；取消勾选停该APP全部旧例外。不提供自动识别国外APP写名单。
- selectedDesired与selectedApplied分开；无 active UID 证据不显示生效数。

### 设置
- 可信WiFi：一处保存/管理profile，可确认多个BSSID，主/旁网关，保护IPv6 auto/off（家庭默认off）。保存时核对当前Network/rev，防正在切网错标。
- DNS：经用户确认的安全上游、同路径备用；不显示多个相互竞争引擎。
- 高级诊断折叠：只读权限/能力、影响对象、近次切换耗时、资源单次快照、日志、备份/恢复预览；主动联网测试单独按钮。
- 关于：版本与核验边界。
- 不引入外网依赖，沿用安全参数引用与DOM textContent；禁止eval或不可信innerHTML。UI打开/切tab/用户动作/实际通知读取；无事件推送则手动刷新，不后台轮询。一次操作的有限确认、RPC超时及toast消失是正常局部机制，不新增setInterval。

## 10. 接口与状态

沿用 V3.2 最小API：status、apps list、config get/set、apply、operation get、diag、backup、restore-preview、restore、logs/logs-clear。旧CLI只能兼容转发或废弃。status只读一致已发布快照，不每次调用probe_all。诊断不改网络。

config set 含 expectedRevision、operationId、严格原子patch；accepted/pending 与 applied 不同，操作超时按ID查询一次而非重复写。状态：mode OFF/BYPASS/ON，operation IDLE/APPLYING，desiredRev/appliedRev、selectedDesired/selectedApplied、listenerHealth、lastChangedAt、errorCode，使用中路径的v4/v6/dns、proofAt。PASS=证据，BLOCKED=确证阻断，UNKNOWN=未验证。进程存在、监听ready、计数一致不单独构成PASS。JSON数字单值且合法，缺字段null/unknown。只在状态改变时写盘，日志限额，包含解析器独立日志。

建议稳定错误码：CAPABILITY_UNKNOWN、DNS_ORIGIN_UNSUPPORTED、VPN_PATH_UNVERIFIED、IPV6_PATH_UNVERIFIED、EXIT_ID_CHANGED、OWNER_CONFLICT、EVENT_SOURCE_LOST、STALE_GENERATION、LOCKDOWN_CONFLICT、CLEANUP_FAILED、CONFIG_CONFLICT。

## 11. 开发与真机验收

A：先收集实际二进制/配置与 Android16 只读能力证据，建立模拟测试、ownership清单。归属或持续防漏不可证时报告限制，不交付虚假严格保护。
B：完成P0，去VPN写操作、单一配置/协调器、双栈按身份终止和guard、DNS归属、迁移安全。通过安全测试才做UI。
C：P1精准事件/差量、故障代预算、生命周期与低占用。
D：P2三页和真实状态、操作确认、备份恢复、无后台刷新。

| 验收 | 通过条件 |
|---|---|
| T01 OFF/国外模式/卸载，切网中OFF | PDM独占资源清理，无旧worker后写，外部VPN与其他模块零改动，失败明确 |
| T02 微信QQ未选，另一APP已选；内核VPN常开 | 受控测试证明普通组v4/v6/DNS本地、保护组批准出口；不足则不支持 |
| T03 取消最后APP/再次选、安装卸载、双开共享UID | 无旧default/自动重选/UID继承；无选中退出解析器 |
| T04 WiFi A→B同wlan0、WiFi↔SIM、双卡/漫游 | 真正网络身份变化才提交，不down/up，安全旧路径可保留 |
| T05 同网走动抖动，重复1000事件 | 无变化0写入、0重启，故障预算不被重置，不自激轮询 |
| T06 家庭IPv4-only旁路由，主网关/SIM仍有IPv6 | 保护组系统DNS/53/DoT/DoH/DoQ/IPv6字面目标无未经授权流量；解析器/bootstrap同安全v4；未选本地v6正常 |
| T07 双栈VPN→家庭v4-only→WiFi/SIM；已有v6 socket/TCP/QUIC | 先约束v6再切v4/DNS，不经SIM漏；双栈独立核验后放开；合法VPN外层不被阻断 |
| T08 指定节点变更/不可达、监听丢失 | 不回当地或其他未经授权路径；不能证明持续锁定则不标严格支持；不操作VPN |
| T09 解析器crash/超时/NXDOMAIN；外部删规则、事件溢出 | NXDOMAIN不误重建；有限重同步与恢复；不假绿，不清他人规则 |
| T10 提交中断/过期、进程异常终止/重启 | 无半提交成功指纹；真实核验、journal恢复、无多写者；保持可证安全约束 |
| T11 portal、Private DNS、lockdown、IPv6-only/NAT64/CLAT、显式选网 | 不篡改系统，未知明示，不泄漏回落 |
| T12 UI连点/冲突/空列表JSON/清WiFi/恢复失败/切网中标记 | 幂等rev/ID、合法数据、正确状态、不虚报生效 |
| T13 空闲24h，WiFi↔WiFi与WiFi↔蜂窝各100次 | 同条件对照RC7，空闲主动检测0次，无定时唤醒/规则重建，资源不累计，实测CPU/RSS/日志/电量 |

性能目标非实测：空闲0主动检查；实质无变0规则写入/0解析器重启；已验证候选至PDM增量提交p95≤300ms目标；普通切网整体1–3秒目标，分别记录系统建立网络、VPN本体恢复、PDM处理，不能把外部恢复承诺为PDM可控。安全优先。对比实际CPU/RSS/唤醒与电量，不能虚构固定数值。

多接口抓包应区分wlan/rmnet/VPN/家庭网关，家庭同接口使用下一跳证据；用受控APP和域名，覆盖原生resolver、TCP/UDP/加密DNS、v6、已有连接，区分VPN外层加密包与泄露。不得记录无关用户隐私；一次检测通过不等于所有场景安全。

## 12. 交付给下一轮审核

- 完整源码、安装包、RC7→新版diff/删除清单，F01–F15对应实现与测试，未解决原因。
- 二进制version/hash/ABI/许可；新增native须源码与可重现构建，Android16实际mksh语法/LF/权限、WebUI及安装卸载验证。
- 设备能力矩阵，尤其原生DNS归属、双栈guard、真实路径、节点锁定、资源所有权；未证明为UNKNOWN。
- T01–T13测试记录、必要脱敏抓包日志、量化性能对照、API与状态样例。
- 迁移预览、备份恢复、规则差异和不改其他模块的证明；未验收不得称生产安全。

本报告为 RC7 静态源码审核的针对性调整清单，并非已经改好的代码。下一次审查请交修改后的完整源码或diff和真机报告，不仅提供安装截图与成功描述。
