# Kernel VPN Tether v5.1：应用名称与搜索修正（2026-11-30）

> 私人定制，不上传 GitHub（等手机验证）。

## 问题
v5.0 用APK提取的label显示名称, 但微信本体(com.DeepSeek.mm)的APK label是英文"WeChat",
搜"微信"搜不到。且部分Google App的label是占位串(Sign-in required等)不准确。

## 修正
1. appDisplayName(): 内置中文映射表优先(微信/闲鱼/支付宝等准确中文名),
   APK提取名其次, 包名末段兜底。→ 显示"微信"而非"WeChat"
2. appSearchText(): 汇集"中文名+APK名+包名末段+完整包名"全部别名,
   搜"微信"能命中显示WeChat的, 搜"wechat"也能命中。
3. 扩充内置中文映射: 翻译/谷歌地图/邮箱/脸书/网飞/通义千问/交管12123/酷安/招商银行等。

## 验证
- 模拟: 微信显示"微信", 搜"微信"和"wechat"均命中 ✓
- app2.js语法OK, 缓存v9 ✓

# Kernel VPN Tether v5.0：应用直连真实名称显示与搜索（2026-11-30）

> 私人定制，不上传 GitHub（等手机验证后再传）。

## 需求
应用直连面板: 直接显示软件名称(不显示包名), 新装/已装App都能按名称搜索。

## 方案
shell层(pm list / dumpsys)拿不到App的真实label(在APK资源里, 无aapt)。
采用: 从每个APK的AndroidManifest.xml+resources.arsc提取真实application label
(pyaxmlparser), 生成"包名→名称"映射表内置到面板。

### 实现
- webroot/appnames.js: 119个已装App的真实名称映射(从APK提取, 4.8KB)
  - 例: com.taobao.idlefish=闲鱼, com.deepseek.chat=DeepSeek, cmb.pb=招商银行,
        com.twitter.android=X, com.radolyn.ayugram=AyuGram
- appDisplayName(): 优先用APP_NAMES真实名 → 内置映射 → 包名末段推断
- 扫描列表/已启用规则/tooltip 全部显示真实名称, 搜索按名称匹配
- 新装App: 不在映射表时用包名末段推断(如NewApp), 仍可按名称搜索

## 验证
app2.js + appnames.js 语法OK, appDisplayName已接入APP_NAMES, 缓存v7。

# Kernel VPN Tether v4.9：应用直连显示优化（2026-11-29）

> 私人定制，不上传 GitHub。

## 改动
应用直连面板从"显示包名"改为"只显示软件名称":
- 扩展 APP_NAME 映射表: 覆盖 60+ 常见国内外 App(WhatsApp/Telegram/Ayugram/LINE/微信/支付宝/淘宝/闲鱼/X/ChatGPT/Netflix/Zalo 等)
- 新增 appDisplayName(): 映射表未命中时, 从包名末段智能推断可读名称(如 ayugram→Ayugram)
- 扫描列表: 主标题显示软件名, 去掉包名小字副标题
- 已启用规则列表: 显示软件名, tooltip 也改成名称+uid
- toast 提示: 用软件名

## 说明
shell 层无法可靠获取 APK 的 application label(需 aapt/Java API), 故采用
映射表 + 包名推断方案: 常见 App 显示准确中文名, 小众 App 显示首字母大写的末段名。

## 验证
app2.js 语法OK, appDisplayName已就位, 缓存版本v6。

# Kernel VPN Tether v4.8：全量安全审计（2026-11-29）

> 私人定制，不上传 GitHub。

## 用两个子代理并行全量审计, 发现并修复的漏洞

### 严重级
1. **kvt-web 命令注入**: JSON参数解析用eval, 可构造 `["check"];touch /pwned` 以root执行命令。
   修复: 严格白名单字符 + 不用eval + set --分词。
2. **uninstall 残留**: 漏杀dns-lifeline/watchdog/integrity-guard; 漏清1603/1605/1606/1608表和ip rule; dns-lifeline不看remove标记→卸载后每2秒重建KVT_FO永久残留。
   修复: touch remove标记 + 杀全部辅助进程 + 清全部表 + lifeline查remove。

### 断网级
3. **dns_align_off 无VPN检查**: net_heal/dns_repair绕过dns_apply直接调它, 无VPN时插shellscaled跳转→DNS进死1053。
   修复: 加 fo_tunnel_ok 判断, 无隧道不插shellscaled。
4. **dns_up_via_tunnel 空dev误判**: route get无输出时返回0(当作隧道)→装DNAT泄露明文DNS。
   修复: 空dev明确return 1。
5. **IPv6重建用add不replace**: 切网后旧v6路由指向死网关不覆盖。
   修复: 改route replace, 与v4一致。

### 竞态级
6. **trap删新实例锁**: 旧守护退出时trap无条件rm watch.lock, 会删掉新实例的锁→多实例竞态。
   修复: 只删锁里pid是自己的。
7. **dns-lifeline与fo_exit打架**: lifeline独立判断隧道(只看出口dev)与主守护fo_tunnel_ok(看接口+1053)结论不一致, 一个建一个撤; lifeline还写FO_STATUS污染主守护状态。
   修复: lifeline只在FO_STATUS=1(主守护判定降级)时动作, 不自己判隧道, 不写FO_STATUS; 链在但顺序错时只重插跳转不F链(避免空窗)。
8. **dns-lifeline无单实例锁**: 软重启重复执行service.sh会双份。
   修复: 加mkdir锁。

## 验证
- 命令注入被挡(pwned未创建), 正常命令/base64参数通过 ✓
- 守护稳定, 生命线单实例存活, DNS链干净, baidu/youtube 200 ✓
- FO=0, private_dns=off, 全脚本语法OK ✓

## 覆盖场景
国外漫游卡/eSIM卡/WiFi无VPN/关闭内核VPN/VPN崩溃/软重启/模块禁用卸载 —— 均已审计加固。

# Kernel VPN Tether v4.7：自动修复深度审计（2026-11-29）

> 私人定制，不上传 GitHub。

## 深挖自动修复的"死等"漏洞并修复

### 发现的5个漏洞
1. **假阳性(致命)**: 旧探测用"国内表>=5500条"判断有网, 但表在网关死时永远TRUE → 自动修复永不触发 → 死等。
2. **无限循环**: NET_HEAL_FAIL无上限, SIM欠费/运营商故障会永远每3轮修一次, 刷屏+浪费CPU。
3. **ICMP误判**: 只ping网关, ICMP被封时误判断网 → 无效修复。
4. **重复调用**: 切网事件+主循环同轮都调, 计数翻倍节流失效。
5. **卡死风险**: 探测ping无timeout。

### v4.7 修复
1. **真实探测**: 用系统DNS解析国内域名(baidu/qq)拿IP作为主判据, 不再用静态表条数; 全部带timeout 3s。
2. **分级修复**: 轻量修复(DNS生命线+刷缓存)每轮做; 深度修复(重建路由)只在第1/4/7/10次, 不频繁。
3. **指数退避**: 失败后冷却2^n轮(上限30轮≈30秒), 失败越多等越久, 不刷屏不空转。
4. **放弃机制**: 连续失败12次判定为"运营商/欠费/SIM问题"(非模块能修), 停止深度重建仅保DNS通道, 只写一次日志; 网络恢复后自动重置重新启用。
5. **每轮去重**: _heal_tick标记确保每TICK只执行一次。

### 验证
- 网络正常: net_probe_ok=TRUE, 计数0/0, 不误触发, 无日志刷屏 ✓
- 守护稳定(stat增长), 生命线存活, baidu/youtube 200 ✓
- 语法OK ✓

## 设计原则
自动修复必须: 探测真实(不假阳性)、有上限(不死等)、有退避(不空转)、能放弃(非模块问题不强修)、能恢复(条件好转自动重启修复)。

# Kernel VPN Tether v4.6：切网自动修复器（2026-11-29）

> 私人定制，不上传 GitHub。

## 需求
网络切换时需要自动修复网络, 用户无需手动干预。

## 实现: net_autoheal() 自动修复器
之前切网只重建规则, 不验证结果——如果重建失败(网关未就绪)或 DNS 卡住, 就一直断。
v4.6 增加闭环修复:

### net_probe_ok() 轻量探测
- 有默认路由 + (主表网关能ping通 OR 国内表>=5500条) = 网络可用
- 不 ping 域名(避免卡死), 只用网关ICMP + 路由表条数

### net_autoheal() 自动修复(探测失败时)
1. 重建国内表(apply_local_cn)
2. 缓存重建域名定向 + 应用直连(不 ping)
3. DNS 生命线(fail-open guard, 确保KVT_FO在链首)
4. 刷 netd 解析缓存(setprop net.dnschange, 无 sleep)
5. 重新探测, 恢复则清零失败计数, 否则下轮继续

### 节流
NET_HEAL_FAIL 计数, 每3次探测失败才真修一次, 避免频繁重建。
网络正常时 net_probe_ok 直接返回, 零开销、无日志刷屏。

### 接入点(3处)
- 网络变化事件后(2540): 切网立即验证+修复
- VPN_MODE=off 分支(2602): 关闭VPN状态也自动转接
- 主循环每轮(2775): 周期性兜底探测

## 验证
- 当前网络正常: net_probe_ok=TRUE, 自动修复不误触发, 无日志刷屏 ✓
- 守护稳定(stat增长), 生命线存活, baidu/youtube 200 ✓
- 语法OK ✓

## 完整保障链(v4.3~v4.6)
- 开机: KVT_BOOT 保命链(护住boot窗口)
- 运行: dns-lifeline 每2秒保 KVT_FO 链首
- 切网: net_autoheal 探测+修复闭环
- 有VPN: DNS交隧道保护VPS/账号; 无VPN: 自动放行转接系统网络

# Kernel VPN Tether v4.5：DNS 全盘审计加固（2026-11-29）

> 私人定制，不上传 GitHub。

## 全盘审计发现的漏洞 + 修补

### 漏洞1: 模块禁用时 DNS 链未清
禁用分支只调 dns_restore(DNAT/IPv6 REJECT), 没清 KVT_FO/KVT_BOOT ACCEPT 链。
修补: 新增 dns_chains_cleanup(), 禁用分支调用, 彻底清理。

### 漏洞2: KVT_FO 可能被 shellscaled 挤离链首
shellscaled/magic_v2ray 的 updateRedirect 会把 REDIRECT→1053 插到 OUTPUT 链首,
若排在 KVT_FO 之前, ACCEPT 放行失效 → DNS 进黑洞。
修补: fo_enter 早退条件增加"KVT_FO 必须是 OUTPUT 第一条规则", 否则重排到链首。

### 漏洞3: 主守护卡住/重启时无人保 DNS
KVT_BOOT 只在 service.sh 开机装一次; 主守护若卡住, 无VPN时 DNS 无保底。
修补: 新增 bin/dns-lifeline.sh —— 独立轻量守护, 每2秒检查:
  - 有VPN(8.8.8.8走隧道) → 什么都不做
  - 无VPN → 确保 KVT_FO ACCEPT 链存在于 OUTPUT 链首
  不碰路由/不 ping 域名/纯 iptables, 极轻。service.sh 开机即启动。

### 漏洞4: 卸载残留
uninstall.sh 已有清 KVT_FO/KVT_BOOT(v4.4), 本版确认保持。

## 三层 DNS 保障(最终)
1. 开机: service.sh 立即装 KVT_BOOT ACCEPT(护住 boot 窗口)
2. 运行: dns-lifeline.sh 每2秒确保无VPN时 KVT_FO 在链首
3. 精细: 主守护 fo_enter/fo_exit 按隧道状态管理(有VPN交隧道, 无VPN放行)

## 验证
- 有VPN: 生命线不干扰, 链干净, youtube 200 ✓
- 无VPN分支: KVT_FO ACCEPT 正确建链首, DNS 通 ✓
- 禁用/卸载清理函数就位 ✓
- 全脚本语法 OK, 生命线+守护均存活 ✓

## 核心原则不变
有VPN→模块保护DNS(防泄露保护VPS/账号); 无VPN→自动放行DNS走系统, 任何重启/切网都有网。

# Kernel VPN Tether v4.4：开机 DNS 保命链（2026-11-29）

> 私人定制，不上传 GitHub。

## 深挖软重启断网 —— 三层加固

### 问题
用户软重启没网、硬重启才恢复。v4.3 修复了 fail-open 误撤 KVT_FO,
但深挖发现更早的时序窗口仍未覆盖。

### 断网时间线
- service.sh 开机等 boot_completed 后还要 sleep 12 秒才启动守护
- 这 12 秒里 shellscaled_dns(来自 magic_v2ray)已装 REDIRECT→1053,
  但 magicdns-proxy(1053)还没起来 → DNS 黑洞
- 本模块的 KVT_FO 保护链要 12 秒后才装 → 窗口期断网

### v4.4 三层加固
1. **开机保命链 KVT_BOOT**: service.sh 在 boot_completed 后**立即**(不等12秒)
   装 KVT_BOOT ACCEPT 链放 nat OUTPUT 链首, 无条件放行 53, 绕过任何 1053 劫持。
2. **有VPN时自动撤 KVT_BOOT**: fo_exit(隧道恢复)第一步撤掉 KVT_BOOT,
   让 DNS 交回隧道 MagicDNS(否则 ACCEPT 会绕过隧道导致国外域名污染)。
3. **无VPN时用 KVT_FO 接力**: fo_enter 装 KVT_FO ACCEPT 链, 与 KVT_BOOT 无缝衔接。
4. **卸载清理**: uninstall.sh 清掉 KVT_BOOT/KVT_FO, 避免卸载后 53 被永久 ACCEPT 残留。

## 验证
- 模拟装 KVT_BOOT: DNS 通(baidu 200) ✓
- 重启守护(有VPN): KVT_BOOT 自动撤销, youtube 200(DNS走隧道干净) ✓
- 当前净状态: 无残留保命链, FO=0, 守护稳定 ✓

## 保留
v4.0/v4.1 所有简化: private_dns不碰、DNS调度器禁用、sim自动解析禁用、切网零空窗1秒轮询。

# Kernel VPN Tether v4.3：软重启断网修复（2026-11-29）

> 私人定制，不上传 GitHub。

## 问题
用户软重启后断网，硬重启才恢复。

## 根因（日志 + 实测确认）
日志 13:32-13:37：软重启时网口剧烈变化(rmnet_data2/3/5反复跳)、守护被杀22秒后重启。
关键：`shellscaled_dns` 链(来自 magic_v2ray/shellscaled, 非本模块)有
`-A shellscaled_dns -p udp -j REDIRECT --to-ports 1053`。

软重启瞬间：VPN(tailscale)还没起来 → fail-open 判定无隧道 → v4.0 的 `fo_enter`
**错误地撤掉了 KVT_FO 保护链** → shellscaled_dns 的 REDIRECT 暴露 →
所有 DNS 被送进还没启动的 magicdns-proxy(1053) 死端口 → 全网断。

## 修复
`fo_enter`(无VPN时)不再撤 KVT_FO, 而是**重建 KVT_FO 的 ACCEPT 链**:
- `-A OUTPUT -j KVT_FO` 放在链首(先于 shellscaled_dns)
- KVT_FO 内 `-j ACCEPT` udp/tcp 53 → DNS 绕过 shellscaled→1053 劫持, 走系统原生DNS
- shellscaled 的 updateRedirect 不会删我们的 OUTPUT 跳转, 稳定共存

## 验证
- 手动触发 fo_enter: KVT_FO=ACCEPT, OUTPUT链首, baidu 200(即使shellscaled劫持1053) ✓
- VPN恢复后守护自动 fo_exit: FO_STATUS=0, KVT_FO撤销, DNS正常 ✓
- 守护稳定(stat增长) ✓

保留 v4.0/v4.1 其他简化: private_dns不碰、DNS调度器禁用、sim自动解析禁用、切网零空窗。

# Kernel VPN Tether v4.0 重构说明（2026-11-28）

> 私人定制，不上传 GitHub。

## 核心原则（用户明确要求，回归简单可靠）
1. **有 VPN** → 模块接管 DNS 保护：防明文 DNS 泄露（保护 VPS IP）、防污染（保护 X/FB 等账号）。
2. **无 VPN** → 模块完全不干预 DNS，交还 Android 系统自己管理，切换网络绝不断网。

## 做减法（删掉导致断网的复杂逻辑）
- `dns_apply` / `dns_guard`：无 VPN 时直接 return（不再装 IPv6 REJECT、不再碰 private_dns）
- `dns_orchestrator`：完全禁用（noop）—— 它反复改 private_dns 导致 netd 重置、软重启断网
- `sim_apply` 守护自动调用：禁用 —— 它每轮 ping 域名会卡死守护（ping 继承 stdin 死锁）
- 删除内置 kvt-xray（33MB）和 dns/ 目录 —— 本地 DNS 代理原型，实测无VPN时 DoH 不通，留着是断网隐患
- `fo_enter`（无VPN）：撤掉本模块全部 DNS 规则（DNAT/IPv6 REJECT/FO链），完全交还系统

## 技术边界（如实告知）
实测：Android 16 + 国内网络环境下，无 VPN 时：
- 系统 DoT（各种服务器）→ 海外域名返回假 IP
- /system/etc/hosts（含 bind-mount）→ netd 不读
- DoH(443) → 国内网络连不上 dns.google/cloudflare
- ndc resolver → 命令不支持

结论：**无 VPN 时无法安全、可靠地让海外 App 解析到真实 IP**。强行全局劫持 DNS 做过滤 = 断网（已实测教训）。故无 VPN 时选择"完全交还系统、保证不断网"，账号保护在有 VPN 时生效。

## 保留的核心（v2.9 就有，稳定可靠）
- 国内 IP 表直连（1603）
- 隧道检测 + 国内表自愈 + 网络指纹切网重建
- fail-open 防断网（隧道断时撤规则）
- VPS IP 保护：隧道没起来绝不发明文 DNS

# Kernel VPN Tether v3.7：DNS 诊断与状态提示（2026-11-28）

> 私人定制，不上传 GitHub。

## 用户诉求
DNS 显示"被污染"但一键修复没用，且不知道该怎么操作。要求区分：
- 外网不通 → 明确提示"当前无科学网络"，不是污染
- 外网通但 DNS 假 IP → "被污染"，给出操作指引

## 实现
### 权威诊断命令 `kvt-web dnsdiag`
- 用 DoH(443, dns.google/cloudflare) 拿真实 IP → 判断**科学网络是否可用**
- 用系统解析(ping)拿当前 IP → 判断是否被污染
- 输出三态：
  - `no_network`：DoH 拿不到真 IP → 外网不通（提示开 VPN）
  - `polluted`：DoH 通但系统解析假 IP → 污染（提示一键修复）
  - `protected`：系统解析真 IP → 已保护

### 面板改造
- 刷新时异步调 dnsdiag（DoH 最多 5 秒，不阻塞面板打开）
- DNS 状态区分三态显示，每种给明确 reason + action：
  - 无科学网络："请先打开 VPN（Tailscale/NetProxy/V2Ray）或检查软路由"
  - 被污染："外网通，手机解析成假IP，点一键修复"
- 一键修复前先诊断：no_network 时直接提示开 VPN，不空跑修复

### 诊断实测（家里 VPN WiFi）
`dnsdiag` 返回 `state=polluted, realIP=142.251.155.4, sysIP=31.13.92.37`
→ 外网通(DoH真IP)、系统解析假IP → 面板显示"被污染"+操作指引 ✓

## 独立运行说明
- 模块已内置 `bin/kvt-xray`（DNS 引擎），不依赖 magic_v2ray/netproxy
- 本地 DNS 代理方案原型已验证可行，但涉及系统 53 劫持，风险高，暂未接入主流程
- 当前保护机制：DoH 用于诊断；系统 DoT 尝试加密；域名字段真实反映状态

# Kernel VPN Tether v3.5：DNS 统一管理修复（2026-11-28）

> 私人定制，不上传 GitHub。

## 问题（用户实测：关 VPN 后微信一直转圈，重启 VPN 模块才恢复）

时间线（日志 12:59）：网口在 rmnet_data2→data4→data1 间频繁跳 + 关 VPN 时：
1. fail-open 误判"隧道已恢复" → 把 DNS 劫持回黑洞
2. fail-open 用 RETURN 放行 DNS，但后面还有 shellscaled_dns 跳转 → DNS 又被送进 1053 死代理
3. 结果：DNS 解析卡住 → 微信转圈

## 根因与修复

### 根因1：fail-open 用 RETURN 无效
KVT_FO 链对 53 端口 `-j RETURN` 只是从自定义链返回继续遍历 OUTPUT，
紧接着命中 `-A OUTPUT ... -j shellscaled_dns` → DNS 又被 REDIRECT 到 1053。
**修复**：改成 `-j ACCEPT`，直接终止 nat OUTPUT 遍历，DNS 走原始目标出去。

### 根因2：隧道存活误判
旧 `fo_tunnel_ok` 只看 1053 有没有监听。magicdns-proxy 在 VPN 关了也常驻监听，
导致误判隧道可用。即使加了 dns_is_clean 也不行——降级下 hosts 缓存能解析出干净IP，
仍会误判恢复。
**修复**：用"8.8.8.8 的实际出口是否走隧道"作最终判据。VPN 真正接管时 8.8.8.8 必走隧道；
关了/残留接口时走物理口 → 判定不可用，保持降级。

### 幂等重建
fo_enter 去掉无条件早退：已在降级但链内容不是 ACCEPT 时会修正重建；
已是 ACCEPT 则直接返回，避免每轮重建产生空窗。

## 验证
- 关 VPN 状态：vpn=- / fo=1（保持降级，不误判）
- KVT_FO 链 = ACCEPT（不再被 shellscaled 劫持）
- DNS 连续 3 次 HTTP 200（0.27/0.15/0.15s），youtube 解析到真实IP 142.251.152.4
- 开 VPN 状态（此前已验证）：fo=0，DNS 走隧道分流

# Kernel VPN Tether v3.4：流量定向模拟（2026-11-28）

> 私人定制，不上传 GitHub。

## 功能
面板新增「流量定向模拟」折叠区（后台功能）：
- 一个开关（启用/关闭定向模拟）
- 一个域名编辑框（增删域名，默认就是那 6 类服务的域名：WhatsApp / LINE / Telegram / 微信 / Zalo / iMessage）
- 真实状态显示（生效条数、当前 eSIM 网口、每个域名解析到的 IP）

## 作用机制（真实生效，不是空架子）
- 添加的域名 → 独立策略表 1608 + ip rule 10002 → 走当前 eSIM 蜂窝网口
- 网口用 `dom_gw_for` 自动选"有 IPv4 网关的蜂窝口"，eSIM 网口变化（data3→data4）自动跟随重建
- /32 主机路由 + /24 段累积缓存（24h TTL，文件 kvt-simcidr.cache），CDN 多 IP 稳定覆盖
- 开关关闭时清表撤规则；模块禁用时一并清理；守护重启自动恢复

## 面板命令（kvt-web）
- `simget`：读配置/状态/开关/条数/当前网口
- `simswitch 0|1`：开关
- `simsave <base64>`：保存域名并立即应用

## 配置/状态文件
- `/data/adb/kvt-sim.conf`：模拟域名
- `/data/adb/kvt-sim.enable`：开关（0/1）
- `/data/adb/kvt-sim.status`：状态
- `/data/adb/kvt-simcidr.cache`：/24 段缓存

## 验证
- 开启后表 1608 有 33 条路由，全部 `via <eSIM网关> dev rmnet_data4`
- 守护重启后从缓存恢复，simget 返回 enable=1 routes=33 ifname=rmnet_data4

## 重要 reality check（已多次实测）
这张卡按目标 IP 放行免流，白名单 IP 是各 IM 真实服务器（连 57.144.5.32:443 返回 WhatsApp 404，改 SNI/Host 填 baidu 返回 403，非白名单 IP 直接超时）。
所以本功能只能让"这几个域名自身的流量"稳定走 eSIM；不能把浏览器/其它 APP 的任意流量变成这些域名的免流流量——服务器不转发、运营商按 IP 拦截。
那 1G 通用流量仍是其它 APP 上网的唯一途径。

# Kernel VPN Tether v3.3 补丁：eSIM 网口自动跟随（2026-11-28）

## 问题
域名定向配置此前把免流通道写死为 `rmnet_data3`。但 eSIM 网口会随重连/切网变化
（实测用户切手机流量后 eSIM 从 `rmnet_data3` 变成 `rmnet_data4`，10.170.131.180），
写死的路由指向失效网口 → 表被清空 → 免流 APP 实际走 VPN/主网，免流失效。

## 修复
域名定向配置里所有通道由 `rmnet_data3` 改为 **`cell` 别名**：
```
wa.me,whatsapp.net,api.whatsapp.net,chat.whatsapp.com,graph.whatsapp.com,www.whatsapp.com=cell
line.me,www.line.me,plus.line.me,linecorp.com,guide.line.me=cell
telegram.org,web.telegram.org,t.me,telegram.me,cdn.telegram.org=cell
weixin.qq.com,api.weixin.qq.com,wechat.com=cell
zalo.me,zalopay.vn,api.zalo.me,zaloapp.com=cell
api.push.apple.com=cell
```
`cell` 由 dom_apply 自动选当前"有 IPv4 网关的蜂窝口"，网口怎么变都能跟上。
缓存 `/data/adb/kvt-domcidr.cache` 的网口字段也自动更新为新口。

## 验证
-改后表 1604 全部 `via 10.170.131.180 dev rmnet_data4`（当前 eSIM）
-6 类服务代表 IP `ip route get` → `dev rmnet_data4 table 1604`
-重启守护后 30 条路由从缓存恢复，仍指向当前 eSIM 口

## 关于"让其他 APP 也借免流卡上网"
实测结论：这张卡按目标 IP 放行免流，白名单 IP 是各服务的真实业务服务器
（连 57.144.5.32:443 返回 WhatsApp 的 404，改 SNI/Host 填 baidu 返回 404/403），
不是通用代理，无法转发其他网站流量。所以不能把其他 APP 的任意流量伪装成这些域名来免流。
本项目只保证：这 6 类通讯服务自身的流量稳定走 eSIM 免流卡。

# Kernel VPN Tether v3.3 私人定制说明（2026-11-28）

> **本版本为客户私人定制，不上传 GitHub。** GitHub 仓库 `phone-private-dns` 停留在 v3.2。

## 白名单 eSIM 定向（6 类通讯服务）

### 需求
一张白名单 eSIM 卡（slot1 / subId2 / 网口 `rmnet_data3`，网关 10.134.22.221），
只放行 6 类通讯软件：**WhatsApp、LINE、iMessage、Telegram、WeChat、Zalo**。
把这些服务的流量定向到 eSIM，紧急情况主网断时可借它保持联络。按"不限流量"设计，
以**域名定向**为主。

### 实现
`/data/adb/kvt-domains.conf`（域名定向，通道=rmnet_data3）：
```
wa.me,whatsapp.net,api.whatsapp.net,chat.whatsapp.com,graph.whatsapp.com,www.whatsapp.com=rmnet_data3
line.me,www.line.me,plus.line.me,linecorp.com,guide.line.me=rmnet_data3
telegram.org,web.telegram.org,t.me,telegram.me,cdn.telegram.org=rmnet_data3
weixin.qq.com,api.weixin.qq.com,wechat.com=rmnet_data3
zalo.me,zalopay.vn,api.zalo.me,zaloapp.com=rmnet_data3
api.push.apple.com=rmnet_data3
```
配合 v3.2 的 /24 累积缓存（`/data/adb/kvt-domcidr.cache`，24h TTL），
CDN 域名多 IP 也能稳定覆盖；守护重建/重启后段从缓存恢复，不丢。

### 实测
- 6 类服务代表 IP 全部 `ip route get` → `dev rmnet_data3 table 1604` ✓
- 重启守护后 22 条路由从缓存恢复，6 类 IP 走向稳定 ✓
- eSIM 网关可 ping 通；但访问 Telegram 实测超时 —— 这是**运营商白名单/APN 在起作用**
  （模块只负责把流量导到 eSIM，是否放行由卡决定，模块无法绕过）

### 说明
- **iMessage 是 Apple 专有，Android 不存在**；仅保留 `api.push.apple.com` 备用域名，实际用不到
- **LINE / Telegram 官方客户端本机未装**（Telegram 用的是 ayugram `com.radolyn.ayugram`）；
  域名定向对网页版/任意客户端都生效，装不装都覆盖
- 微信 IP 是国内云（43.163/43.130），按用户需求纳入 eSIM 定向；若卡不放行微信会连不上，可自行从域名配置删掉 weixin/wechat 行
- `APP_IF` 配置（App 强制走 eSIM）本次未启用，已清空；应用直连表仍只服务咸鱼走国内网

### 顺带修复（v3.3）
- `app_uid()` 支持多 UID（`pm -U` 在 Android 15/QTI 返回逗号分隔多 UID，旧版只取单个）
- `app_apply` 为每个 UID 建规则

# Kernel VPN Tether v3.2 更新说明（2026-11-28）

## 域名定向 CDN /24 段累积缓存（海外 IM 走 eSIM）

### 需求
把 `wa.me`、`api.whatsapp.net`、`web.telegram.org`、`www.line.me` 这几个域名定向到
eSIM 卡的蜂窝网口（本机 eSIM = slot1 → subId 2 → `rmnet_data3`，网关 10.134.22.221），
让这些海外 IM 的流量走 eSIM，不占 VPS 出口。

### 难点
这几个域名都是 CDN / Anycast，DNS 每次返回不同的 IP：
- WhatsApp / wa.me：57.144.5.32、57.144.203.32、157.240.11.53
- Telegram：149.154.167.99
- LINE：3.168.147.26 / 78 / 84 ...

模块原来的域名定向只把「本次解析到的 IP」加一条 /32 路由，且守护每 5 分钟 `dom_apply`
会 `flush` 整张表重建 —— 结果每次只覆盖一个 IP，其余 CDN IP 仍走 VPN。

### 修法（v3.2）
1. `dom_apply` 对定向域名的解析 IP，除 /32 外再补一条所在 **/24 网段** 路由（覆盖同段浮动）
2. 新增累积缓存 `/data/adb/kvt-domcidr.cache`（格式 `CIDR|网口|时间戳`，TTL 24 小时）：
   - 每次 domapply 把新 /24 段写入/刷新缓存
   - 每次 flush 表后先从缓存恢复所有有效段（网口仍存在才恢复）
   - 多次解析的不同段得以累积保留，不再被 flush 清空

### 实测
配置 4 个域名定向到 rmnet_data3 后，缓存累积出 5 个 /24 段：
`57.144.5.0/24`、`57.144.203.0/24`、`157.240.11.0/24`、`149.154.167.0/24`、`3.168.147.0/24`

守护重启（触发重新 domapply）后，5 个段全部从缓存恢复到表 1604，所有已知 CDN IP
`ip route get` 均显示 `dev rmnet_data3 table 1604` ✓

### 配置位置
`/data/adb/kvt-domains.conf`（面板「域名定向」里也可编辑）：
```
wa.me,api.whatsapp.net=rmnet_data3
web.telegram.org=rmnet_data3
www.line.me=rmnet_data3
```
> 网口名 `rmnet_data3` 是 eSIM(slot1) 的数据口。换机/eSIM 换槽后需在面板改成对应网口，
> 或直接写 `cell`（自动选有 IPv4 网关的蜂窝口）。

# Kernel VPN Tether v3.1 更新说明（2026-11-28）

## 面板新增「内核 VPN 模式」选择器

一个下拉菜单，5 个选项，全部落到实处（不是空架子）：

1. **自动识别**（默认）：沿用 detect_vpn 的自动逻辑，谁接管默认路由就用谁，自动匹配当前运行的 VPN
2. **NetProxy** / **Magic V2Ray** / **Tailscale**：手动指定只用某个内核
   - 下拉项由 `kvt-web candidates` 实测生成：检测已安装（模块/包）+ 运行中（接口有 IPv4）
   - 手机上装的三个内核 VPN 都自动进下拉；运行中的带 ● 标记
   - 未安装的置灰不可选
3. **关闭 VPN**：手机走原生 WiFi/蜂窝，不经过任何隧道

### 行为细节（都已实测）
- 选 off → 清掉本模块全部分流/DNS 规则 + 建表 1606(default via 物理网关) + ip rule 10040，
  覆盖 Tailscale 的全局规则。`8.8.8.8` 从 `dev tailscale0` 变成 `via 192.168.5.2 dev wlan0 table 1606`
- 指定某内核但它没运行 → 同样走原生网，**不会偷偷切到别的 VPN**（避免"我选了 V2Ray 结果走 Tailscale"）
- 从 off 切回 → 撤销原生规则 + 主动重建域名定向/应用直连（否则咸鱼直连规则会丢）+ 重新接管 VPN
- 改配置后守护每轮热重载，2 秒内自动生效，不用重启守护

### 智能分流开关
- 关闭智能分流 = profile global = `LOCAL_CN=0` + `MODE=global`，本机所有流量走全局 VPN（面板文案已明确）

### 备份
改动前备份：`~/workspace/kernel-vpn-tether.bak-v3.0-093113/`

# Kernel VPN Tether v3.0 更新说明（2026-11-28）

本次更新解决三个真实问题，全部经过实机验证，不是空架子。

## 1. 修复"咸鱼\淘宝等 App 走 VPN 导致服务器丢失"（根因已定位）

### 真正的根因（和之前的猜测不同）
闲鱼 `com.taobao.idlefish` 是**加固/多开 App**：
- 它**没有** `/data/data/com.taobao.idlefish` 目录（codePath 是 `/data/app/~~随机目录/`）
- 旧版 `app_uid()` 第一优先级 `stat /data/data/<包名>` 失败
- 兜底解析 `dumpsys package` 的 **`userId=`** 字段 —— 那其实是"共享 UID 组名"，不是数字 UID，取不到
- 结果：判定"没装这个应用" → **UID 直连规则没建** → 咸鱼流量走 tailscale0（海外出口）→ 阿里风控拒绝登录 → "服务器丢失/慢"
- 日志铁证：`com.taobao.idlefish||bad|wlan0|没装这个应用`

### 修法
`app_uid()` 增加两级可靠兜底：
1. `pm list packages -U` 精确匹配 `package:<pkg> uid:<数字>`（主兜底，实测稳定返回 10426）
2. `dumpsys package` 的 **`uid=`**（权限行里的真实 UID，不是 `userId=`）

### 验证（ip route get ... uid 10426）
- 修复前：`155.102.54.136 dev tailscale0 table 52`（走 VPN，海外 IP）
- 修复后：`155.102.54.136 via 192.168.5.2 dev wlan0 table 1605`（走国内网）
- `apps.status`：`com.taobao.idlefish|10426|ok|wlan0|`

**这已覆盖所有 App**：任何加固/普通 App 只要加进"应用直连"名单，都能稳定拿到 UID 建规则。

## 2. fail-open：VPN/依赖崩溃时保证原生网络可用

### 问题
shellscaled 的 `shellscaled_dns` 链把所有 53 端口 DNS REDIRECT 到 `127.0.0.1:1053`（magicdns-proxy）。
当 tailscaled / magicdns-proxy / Vector 崩溃时，1053 上游没了，但 REDIRECT 规则还在 →
**所有域名解析被送进死代理 → 信号满格却上不了网**。

### 修法
新增 `dns_failopen_guard()`，守护每轮检测隧道可用性：
- 隧道/依赖挂了 → 在 nat OUTPUT 链首插 `KVT_FO` 链，对 53 端口直接 RETURN（放行走系统 DNS），撤 IPv6 REJECT
- 隧道恢复 → 移除 KVT_FO，重新接管 DNS 分流
- 关键：不删 shellscaled 的规则（它会自动装回），而是用链首 RETURN 例外稳定共存

### 实测
杀掉 magicdns-proxy 后 3 秒：`failopen=1`，KVT_FO 链建立，`www.baidu.com` 仍能解析（走原生 WiFi）。
进程恢复后 4 秒：`failopen=0`，KVT_FO 移除，DNS 重新接管。日志完整记录双向切换。

## 3. 面板"网络体检"：真实状态，杜绝假数据

### 问题
旧面板 `localCNRoutes` 读缓存，且部分计数用 BusyBox `ip`（不支持 `table <编号>`，返回空），
出现"显示已生效 6239 条，实际读表不对"的假象。`cmd_status` 里 `cnRoutes` 甚至读的是 table 1600（旧表号）。

### 修法
- 新增独立命令 `kvt-web check`，**全部现场实测**：守护存活、隧道、国内表真实条数（强制 `/system/bin/ip`）、
  国内 IP 出口（必须走物理口）、国外 IP 出口（必须走隧道）、应用直连规则、DNS 洁净度、fail-open 状态
- 面板新增"网络体检"卡片，每项红/黄/绿点 + 真实数值，30 秒自动刷新，修复后自动重新体检
- `write_stat_cache` 的 cn4/cn6 改为每轮读实表，不再缓存旧值
- `kvt-web` 顶部定义 `IP=/system/bin/ip`，所有体检查询强制用 iproute2

实测 check 输出：`cn4:6239 cn6:3493 cnOK:1 cnPath:1 gwPath:1 appRule:1 dnsOK:1 failopen:0`

## 4. 顺带修复
- `apply_local_cn()`：探路从"先 flush 后 add"改为"先 replace 探测，成功才 flush 重建"，网关暂不可达时保留旧表，不留空表
- SHARE=0 分支：本机直连自愈改为实时读表条数（空表/半表立即重建），不再只看 ip rule 存在与否
- module.prop 版本 v2.9 → v3.0

## 备份
改动前的完整模块备份：`~/workspace/kernel-vpn-tether.bak-20261128-085956/`

# Kernel VPN Tether（三内核兼容的热点 VPN 桥）

给已 root 的 Android 做的"通用热点桥"：**不绑定某个 VPN App**，而是识别手机上正在运行的内核 VPN 隧道，把 Wi‑Fi 热点 / USB / 蓝牙共享出去的流量接进隧道；本机 App 的流量完全交给各个 VPN 模块自己的规则，互不干扰。

```
热点客户端 --(fwmark)--> 策略路由表 --> 当前内核 VPN 隧道 --> 出口
```

## v2.9 应用直连：解决"国内 App 被当成国外流量"（2026-11-27）

用户反馈：登录闲鱼失败，怀疑被当成外网、服务器丢失。

### 根因（实测数据）
| 域名 | 解析 | 走向 |
|---|---|---|
| `www.goofish.com` | 155.102.54.x（阿里云海外） | `dev tailscale0`（VPN） |
| `guide-acs.m.taobao.com` | 47.246.99.x（阿里云海外） | `dev tailscale0`（VPN） |
| `acs.m.goofish.com` | 203.119.252.x（国内） | 国内表直连 ✓ |

- 用国内 DNS（223.5.5.5 / 114.114.114.114）解析 `www.goofish.com` **也是** 155.102.54.x，说明不是 DNS 污染，是厂商自己把海外节点写进了 A 记录。
- 这些段不在 `china-v4.txt` 里 → 命中"其余外网走 VPN" → 出口 IP 变成美国（实测 `ipinfo` 返回 `38.64.56.15 / Los Angeles`）→ 阿里风控看到海外 IP，登录被拒（提示"服务器开小差"）。
- 光靠 IP 表永远堵不住：厂商会加新段，App 还可能用 HTTPDNS 拿到表外 IP。

### 方案：按 App（UID）强制走物理网
- `表 1605` + `ip rule add uidrange <uid>-<uid> lookup 1605 pref 10050`（晚于域名定向 10001，早于国内表 10500）。
- 表 1605：`default via <网关> dev <物理口>`，另加 `100.64.0.0/10` / `100.100.100.100` 走隧道（保 Tailscale 内网与 DNS 可用）。
- **IPv6 同步处理**：阿里海外节点也有 AAAA（`2404:2280:...`），只做 v4 的话 App 走 v6 仍从隧道出；物理口有 v6 网关就跟直连，没有就让 v6 快速失败回落 v4。
- 不管 App 用系统 DNS 还是 HTTPDNS、解析到哪个 IP，它的流量都从物理网出 → 出口 IP 是国内。
- 换网（WiFi↔蜂窝）时自动重建（表 1605 的网关变了）；配置变了立即重建，否则每 5 分钟复查（防应用重装后 uid 变）。

### 面板
「应用直连」折叠区：常用 App 一键勾选（闲鱼/淘宝/支付宝/微信/京东/美团/抖音/云闪付/招行/工行）、手动填包名、或「扫描已装应用」搜索后勾选。每个 App 显示 `直连 wlan0` / `没装这个应用` 等状态。

实测（`ip route get ... uid 10426`）：
- v4 `155.102.54.136` → `via 192.168.5.2 dev wlan0 table 1605` ✓
- v6 `2404:2280:1b9:0:3::22` → `via fe80::a:1 dev wlan0 table 1605` ✓
- 对照 uid 2000：仍走 `tailscale0 table 52`（其它流量行为不变）

> 注意：规则只对**新建连接**生效。改完把闲鱼从后台划掉重开再登录。

## v2.8 修复入口提到首页 + 域名「填进去就生效」（2026-11-27）

用户反馈：「我没看到你说的一键修复网络」「我就把域名填进去，模块能自动连接生效，不通自动在几个域名之间切换」。

### 1. 一键修复搬到首页（不再是折叠里的按钮）
- 状态卡片下方常驻一条修复条，任何时候都看得见：**一键修复网络**。
- DNS 变红时这条自动变成红色并写出原因（被污染到哪个 IP / 解析失败），按钮变「立即修复」；修好变绿写结果，不用再翻「维护」。
- 手机独立完成，全流程 5–10 秒。实测 6.1 秒返回 `heal=ok`。
- 修复时顺带重建域名定向的 /32 路由（换网/隧道重连后网关变了，旧路由会指向死路 → 表现为"域名填了但打不开"）。

### 2. 域名定向改成"填进去就自动生效"
- 输入框**回车、离开输入框、粘贴**都会自动应用，不用点保存；一次可粘贴整段规则（多行 `域名=通道`）或纯域名列表。
- 同通道的域名自动合并到一行并去重。
- 规则列表每条后面直接标状态：`生效 2/3`（绿）或 `暂不通，自动重试`（黄），长按/悬浮可看每个域名解析到的 IP。
- 状态来自 `/data/adb/kvt-dom.status`（`kvt-web domstat`），面板每 15 秒自动刷新一次。

### 3. 不通自动切换 / 自动重试
- 一组里放多个域名（`a.com,b.com,c.com=通道`），它们互为备份：某个解析不出来、或它指定的网口此刻不在（NetProxy 关着、蜂窝没起来）→ **只跳过它自己**，让它走默认分流，不会指向死路导致断网。
- 守护在还有不通域名时每 44 秒自动重试；网口回来（如打开 NetProxy）后自动接上，不用人管。
- 实测：`www.sina.com.cn=netproxy` 在 NetProxy 关闭时标 `bad` 且不进路由表（走默认、不断网）；打开 NetProxy 后 8 秒内自动变成 `ok` 并建上路由。

### 4. 并发锁 + 全局模式验证
- `dom_apply` 加 `mkdir` 互斥锁（本机 toybox 没有可靠 flock）：面板保存与守护会同时触发重建，之前会交错出一份"同一域名 ok/bad 各一行"的脏状态，路由计数也偏低；现在改为写临时文件 + 原子改名。
- 实测 **global 模式（所有流量走 VPN）下域名定向依然抢先**：表 1604 里的百度 IP 走 `rmnet_data4`（蜂窝），不在表里的 8.8.8.8 走 `tailscale0`。也就是"全局走卡流量 + 指定域名单独出口"可以同时成立。

## v2.7 面板自助修复 + NetProxy 开关 + 域名定向增强（2026-11-27）

用户诉求：「再出现刚才那种情况，不连电脑，点修复就能修好」「NetProxy 换成一个开关，要用的时候打开」「域名定向把每个网口都单列出来，我把域名填进去就行，不通自动在几个域名之间切换」

### 1. 一键修复（`kvt-web heal`）
面板 DNS 变红时的「一键修复」和「维护 → 一键修复网络」调用同一个入口，全在手机上完成：

| 层 | 动作 |
|---|---|
| ① | `dns_dnat_flush` + `dns_v6_reject_on` + `dns_align_off`（私人DNS=off、Tailscale MagicDNS 开、UDP/TCP 53 入代理） |
| ② | 连刷 3 次 `net.dnschange` 逼 netd 丢掉被污染的解析缓存（本机没有可用的 flush 命令） |
| ③ | 隧道没起来：Tailscale 只补 `accept-dns`；没有 Tailscale 接口则按 NetProxy 开关意图 `np_start` |
| ④ | 还脏 → 写 hosts 兜底再复测 |

返回 `heal=ok|dirty` + 复测到的 YouTube IP + 实际执行过的步骤。实测：人为把 `private_dns_mode` 改成 `opportunistic`，守护停掉，点修复 5 秒内恢复成 `off` 且解析干净。

### 2. NetProxy 改成开关
原来「修复 / 切 TUN」两个按钮合成一个开关（`kvt-web np on|off`）：

- 打开：`np_force_tun()` 保证 TUN 后端（eBPF 没有 TUN 接口，热点没法送进去）→ 修规则集下载器（走节点会回 400）→ 起核心 → 失败自动清 `cache.db` 重试一次
- 关闭：`netproxyctl service stop`，并重建域名定向（指向 netproxy 的 /32 路由会失效）
- `NP_WANT` 只记录用户意图，守护**不**去强制关闭它（它自己的 `service.sh` 会开机自启，两边对打会死循环）

### 3. 域名定向：每个网口单列 + 一行多域名
- `kvt-web ifaces` 列出所有有 IPv4 的网口（名字/类型/地址/网关/是否当前出口），面板据此生成下拉和网口标签
- 通道除 `vpn|wlan|cell|block|direct` 外，可以直接写网口名：`tailscale0`、`netproxy`、`rmnet_data4`、`wlan0`
- 一行可填多个域名（逗号分隔）：`chatgpt.com,chat.openai.com=vpn`；某个域名解析失败只跳过它自己，其它照常生效
- 生效时机：面板「添加」立即重建（不用点保存）；守护看到配置 mtime 变立即重建，否则每 5 分钟重解析一次；**换网（WiFi↔蜂窝）时也重建**（网关变了，旧 /32 路由会指向死路）
- 物理口写 `via <网关> dev <口>`，隧道口（point-to-point）写 `dev <口>`

实测：`www.baidu.com=rmnet_data4`、`www.qq.com,www.163.com=wlan0`、`www.sina.com.cn=netproxy` 三条同时生效（4 条路由，pref 10001），混进一个不存在的域名不影响其它；关掉 NetProxy 后指向它的那条自动消失，打开后自动补回。

## v2.4 DNS 防泄露 + 开机不卡（2026-11-26）

用户诉求：「私人dns功能加强，保护VPS的IP不要被轻易污染；重启后各种模块加载都要正常、不要太卡」

### DNS 防泄露（核心：隧道断了绝发明文 DNS）
原方案有个泄露窗口：开机隧道没连上时 DNAT 规则已装，8.8.8.8 的明文 UDP 53 会走物理网卡发给运营商——查询内容泄露、可被污染/探测。

新增 `dns_up_via_tunnel()`：装 DNAT 前先验证上游 IP 的出口 dev 必须是隧道（tailscale0/netproxy/tun*/xraytun0/wg* 等）；`dns_guard` 每轮也校验，隧道断开/切网重连时**立即撤掉 DNAT + IPv6 REJECT**，回系统 DNS 等隧道恢复。

实测：强制 8.8.8.8 走 wlan0 → DNAT 从 2 条自动降到 0 条；恢复隧道 → 自动装回 2 条。期间国内网站仍可解析（系统 DNS），国外暂时失败但不泄露。

### 开机错峰（不卡）
- service.sh 等待从 8 秒延长到 12 秒，避开各模块（TEESimulator/Vector/netproxy/wx-guard）的 service 阶段高峰
- integrity-guard 延后 60 秒启动（它 6 小时才自检一次，不急）
- 修复开机重复建表：`NET_FP` 初始化为当前值，避免第一轮误判"网络变化"重复建 9700 条
- 单实例锁持续校验：连续 2 次发现锁不属于自己就退出，防止看门狗在重启空窗拉起的旧实例与新实例互抢路由表

实测并发启动 3 个守护，最终只剩 1 个持锁实例。

## v2.3 全场景复查（2026-11-26）

用户要求复查"电报类外网软件、国内网站、切换网络"是否还有漏洞。逐项实测 + 修掉 3 个隐藏问题：

| 场景 | 实测结果 |
|---|---|
| Telegram（api.telegram.org 149.154.166.110） | 解析真实 IP、出口 tailscale0、302 |
| WhatsApp / Zalo / TikTok / Twitter / Reddit / YouTube / Google | 解析干净、全部走 VPN |
| 百度 / 西瓜 / 抖音 / B站 / 淘宝 / 京东 / 微博 / QQ | 全部走 wlan0 直连、200 |
| Telegram IPv6（2001:67c:4e8::） | 走 tailscale0；国内 IPv6（240e::）走蜂窝 |

修掉的隐藏漏洞：
1. **IPv6 表空不自愈**：蜂窝口切换时 IPv6 建失败，v4 满但 v6 空，之后因复用判断直接 return 永不重建 → 国内 IPv6 全走 VPN。现在把 IPv6 条数纳入复用判断和守护自愈；且只在物理口真有全局 v6 地址时才重建（避免运营商没下发 v6 时每轮白跑 6000 条 v4）。
2. **current_uplink 缓存失效**：用管道调用（`$(current_uplink | head -n1)`）时函数在子 shell 运行，缓存写不回父 shell，每轮重复跑 dumpsys。缓存改为 1 秒（切网时最多旧 1 秒，指纹检测能立刻纠正）。
3. **IPv6 DNS 拦截漏判**：`dns_guard` 只看主表 default，切网瞬间主表为空时不重建 IPv6 REJECT 规则 → 域名卡 5 秒的老问题复现。改为查所有策略表的物理默认路由。

## v2.2 修复：WiFi/流量切换后自动重建（2026-11-26）

用户反馈"WiFi 和流量切换后掉线、不能使用"。真机排查出两个根因：

1. **网关取错**：`ip route show table all` 里 IPv6 默认路由也写成 `default via fe80::... dev wlan0`，旧正则把 link-local 地址当 IPv4 网关 → 6000 条 `route add` 全部失败、表被清空、国内流量全落回 VPN。改用 `ip -4 route` + 严格 IPv4 匹配。
2. **出口判断不准**：切换时旧网络（如 wlan0）的默认路由可能还残留在自己路由表里，`current_uplink()` 只看路由表会选错网卡。改为优先读 `dumpsys connectivity` 的 Active default network（2 秒缓存，不拖慢面板）。

新增三层自愈：
- **网络指纹**：每轮（2 秒）对比"出口设备 + IPv4 网关"，任一变化立即重建国内表 + DNS 规则
- **网关连通性**：每 10 秒 ping 表里的网关，不通就重建（覆盖 dumpsys 还没更新的瞬间）
- **复用判断加强**：出口名相同但网关变了（WiFi 重连）也触发重建

实测：清空 1603 表后 12 秒内自动恢复到 v4 6239 / v6 3493；切换后西瓜 0.47s、抖音 0.42s、YouTube 200 / 2.2s、Google 200 / 1.4s。

## v2.1 新增：Play Integrity 自愈守护（2026-11-26）

X App 登录报「请使用官方 X 应用程序」，根因是 Play Integrity 认证失败（本机 TEE 损坏、原 keybox 证书 2026-01 已过期、PIF 配置冲突）。修好后 X 登录成功；为避免以后 keybox 到期又掉登录，新增 `bin/integrity-guard.sh`，开机自启、每 6 小时自检：

- **PIF 配置固化**：强制 `spoofProvider=false`、`spoofVendingSdk=false`（硬件 keybox + Android 13+ 必须这样）
- **keybox 自动续期**：解析叶证书有效期（无 openssl，用 base64 + `date -d`），剩不足 14 天自动从 yurikey 拉新 keybox，校验结构/有效期/Google 撤销列表后替换，且与当前相同则不重复更换
- **认证链路热重启**：只杀 TEESimulator + DroidGuard 让新 key 生效，**不重启手机、不动其它模块**
- 日志：`/data/adb/kvt-integrity.log`；手动执行：`sh /data/adb/modules/kernel-vpn-tether/bin/integrity-guard.sh check`（或 `force` 强制换）

> 注意：keybox 来自公开源，证书到期日取决于上游；守护会在剩 <3 天时写警告日志。

## v2.0 修了什么（2026-11-26）

用户反馈"面板打开慢"和"netproxy 打不开，怀疑是分流搞的"。实测结论：**面板是真慢，NetProxy 跟分流没关系**。

### 1. 面板打开：2.2 秒 → 0.19 秒

| 原来的做法 | 现在的做法 |
| --- | --- |
| 每次打开面板都现场跑 `settings get`（binder，≈100ms×2）、`getprop`、`iptables -S`（≈50ms）、`ping youtube`（1 秒，缓存过期时）、外加十几次 `sed/grep` fork | 守护每 2 秒本来就在算同一批数据，顺手写进 `/data/adb/kvt.stat`；面板只读这个文件（≈10ms），只有文件过期（>30 秒，说明守护挂了）才现场算 |

真机计时：`kvt-web status` **1.56 / 1.67 / 2.24 秒 → 0.19 / 0.19 / 0.22 秒**。顺带把配置读取从 7 次 `grep -m1` 合成一次循环，`config{}` 里那堆前端根本没用到的字段直接不发了。

### 2. NetProxy 打不开：不是分流的问题，是它自己的规则集下载

用户看到的是「核心或控制接口未在限定时间内就绪：sing-box 进程已退出」。它的 `sing-box.log` 里写着真正的死因：

```
FATAL start service: start router: initialize rule-set[8]: geosite/geolocation-!cn:
  unexpected HTTP response status: 400
```

- NetProxy 的配置里 `http_clients: [{"tag":"s-download","detour":"Proxy"}]` —— **规则集下载走的是"Proxy"出站，也就是走订阅节点**。
- 这台机器上被 `Auto` 选中的那个节点对 `raw.githubusercontent.com` 返回 **HTTP 400**，于是 11 个规则集全部下载失败 → sing-box 启动即 FATAL 退出 → 面板报"未就绪"。
- 同一个 URL 用 `curl` 直连是 **200**，所以这不是网络不通，更不是分流把路堵了（把本模块的 `10500` 规则和 53 DNAT 全部删掉照样失败，已做 A/B 验证）。
- 规则集缓存 `cache.db` 校验失败（sing-box 升级到 1.15 后格式变了）→ 必须重新下载 → 于是每次都卡在这里。

**修法**：把下载器改成走 `direct`（由本模块的隧道 / tailscale 出网），并在启动失败时清掉校验失败的 `cache.db` 重试。

```json
"http_clients":[{"tag":"s-download","detour":"direct"}]
```

改完实测 `netproxyctl service start` → `state=ready`，`sing-box 服务启动完成 (PID: 16792)`。

### 3. 面板新增「NetProxy 核心」卡片

- 显示：`运行中 · eBPF 后端` / `运行中 · TUN` / `已停止` / `未安装`
- 右侧「修复」：修下载器配置 → 重启核心 → 起不来就清缓存再试（实测 2.5 秒修好）
- eBPF 后端时多出一个「切 TUN」：**eBPF 没有 TUN 接口，本模块没法把热点流量送进去**；只有 TUN 后端才能被共享给热点。切换前会备份 `inbound.json`，可以随时在 NetProxy 里改回去。

### 4. 内核优先级

`kvt.conf` 里 `CORES` 为空时用内置顺序 `netproxy xraytun0 tailscale0`；`detect_vpn` 新增"**先看实际出口**"：同时开着两个 VPN 时，谁真正接管了默认路由就用谁，避免面板显示 `NetProxy`、实际走 `Tailscale` 这种自相矛盾（也会让热点流量被送进一个没在用的隧道）。

> 建议：**同一时间只开一个 VPN**。两个同时开时 Android 只会走其中一个（通常是后装规则的那个），另一个纯属白耗电。

## v1.9 修了什么（2026-11-26）

用户反馈"重启后国内直连不稳定、西瓜视频很慢、怀疑走国外；分流模块打开很慢"。真机排查后一共挖出 5 个问题，其中两个是致命的：

| # | 问题 | 实测证据 | 修法 |
| --- | --- | --- | --- |
| 1 | **每个新域名解析卡 5 秒**（西瓜/抖音要拉十几个域名 → 几十秒白等） | 同一台机器：`curl -w %{time_namelookup}` 全部 5.2s；与 DNS 上游无关（8.8.8.8 / 1.1.1.1 / 223.5.5.5 都一样） | WiFi 下发的第一个 DNS 是**链路本地 IPv6**（`fe80::a:1`），手机没有可用 IPv6 出口 → 查询进黑洞，Android 死等 5 秒才回落 IPv4。改成给 IPv6:53 回 `icmp6-port-unreachable`，立即回落 → **0.12~0.3 秒** |
| 2 | **重启后国内流量全走 VPN**（表空、规则还在） | `ip rule` 有 10500 查 1603，但 `ip route show table 1603` 只剩 1 条 | 两个原因叠加：① `ip -batch` 没加 `-force`，探路那条重复路由让批量**在第一条就中止**；② 守护只检查"规则在不在"，不检查表里有没有路由 → 永远不会重建。现在改成批量 `-force` + 每轮按**条数**自愈 |
| 3 | **建表要 60 秒**，期间国内全走 VPN | `while read` + `printf` 循环 6242 次要 32 秒（每次 fork ~5ms） | 用 `sed` 一次生成批处理文件，`ip -force -batch` 写入：**6239 条 + 3493 条共 3 秒**（原来 60~90 秒） |
| 4 | **同时跑 4 个守护**，互相 flush 对方的表 | `ps` 里 4 个 `kvt.sh watch` | 加 `mkdir` 单实例锁 + 1 秒后校验归属，并发启动只留一个 |
| 5 | 面板打开慢（7.5s） | `kvt-web status` 计时 | 新增 `kvt.sh statq` 精简状态（不再 dump iptables/路由表）+ YouTube 解析结果缓存 25s → **1.5 秒** |

另外：`LOCAL_CN_PREF` 从 12000 改到 10500，避开 Android netd 自己用的 10000/11000/12000 规则号；出口网卡变化（WiFi↔蜂窝）时也会自动重建表。

### 关键教训

- **"规则在"不等于"表能用"**。路由表会被外部（netd / VPN 重配）清空而规则留着，自愈逻辑必须校验内容而不是存在性。
- **`ip -batch` 遇错即停**。批量命令一定要配 `ip -force -batch`，否则一条冲突就让整批白做。
- **DNS 探测不能用缓存域名**。用 `ping www.baidu.com` 判断上游健康度，命中的是 Android 的缓存，会把已经黑洞的上游判成健康。
- **shell 函数的循环变量别复用**。`dns_dnat_flush` 内部也用了 `_u`，把调用方的循环变量覆盖成备选列表最后一项（9.9.9.9），结果主上游 8.8.8.8 从来没被真正测过，永远用最后一个备选。函数内的临时变量一律加前缀（`_fu` / `_cand`）。

## v1.8 修了什么（2026-11-25）

上一版把"国内直连"和"DNS 防污染"跑通了，但在**国外**和**上游被封**这两种情况下还会翻车。v1.8 补的就是这两块：

| 问题 | 原因 | 现在的做法 |
| --- | --- | --- |
| 到国外出差后国内网站打不开 | 1603 表把国内 IP 钉到"物理出口"，国外时这个出口是当地运营商，绕地球一圈 | 新增 `REGION_AUTO`：SIM 国家码判定在国外 → **自动关掉国内直连，全部走 VPN**；回国自动恢复，不用手动切 |
| 国外酒店/机场里整机"上不了网" | 53 端口被 DNAT 到 `8.8.8.8`，当地把它封了就一条路都没了 | DNS 上游改成 **8.8.8.8 → 1.1.1.1 → 9.9.9.9 依次尝试**，每分钟探一次活性，全都不通就回退系统 DNS（宁可被污染也不整机断网） |
| 面板看不到 IP 表有多少条 | 只有"更新"按钮 | 「国内 IP 表」卡片直接显示 **总条数 / IPv4 / IPv6 / 已生效条数** |
| 默认值不符合直觉 | 默认 `MODE=global` + 本机不分流 | 默认改成 `MODE=smart` + `LOCAL_CN=1`，装好就是"国内直连、其余走 VPN" |

> 「所有外网都走 VPN」是怎么保证的：1603 表**只钉国内网段**，除国内 IP 之外的流量全部落到内核 VPN 自己的默认路由 —— 所以任何 App、任何网站（包括冷门域名、UDP/QUIC、IPv6）都不需要额外配置。

## v1.6 修了什么（2026-11-25）

前一版"Wi‑Fi 下开智能分流仍打不开 YouTube"，实测定位到 **不是路由问题，是 DNS 污染**：

| 现象 | 实测证据 |
| --- | --- |
| `www.youtube.com` 解析成 `185.45.5.35` / `31.13.x` / `104.244.42.197` | 典型的 GFW 假 IP 段 |
| 同一时刻 DoH（dns.google，走隧道 443）返回 `142.251.152.4` | 说明出口和路由都是通的 |
| 用真实 IP `curl --resolve` 访问 YouTube | **HTTP 200** |

也就是说：路由早就对了，包也能出去，只是**域名被解析到假地址，怎么走都到不了**。

修复内容：

1. **DNS 防污染成为独立能力**（不再挂在本机分流上）。私人 DNS 设为 `dns.google`（DoT over 853，走隧道，实测 Wi‑Fi/蜂窝都通），并加守护盯着——被其它模块（如 shellscaled MagicDNS）改回 `opportunistic` 就重新接管。
2. **网络没就绪时不动 DNS**。开机前几十秒 tailscale 还在重连，此时 DNS 本来就不通，旧逻辑会误判"DoT 不可用"并回滚，等于自己把好配置毁掉。
3. **热点共享开关彻底独立**。以前"关闭共享"会把 `MODE` 写成 `off`，连带本机分流一起关；现在 `SHARE` 是独立开关，守护每轮热重载配置，关共享只停热点，本机分流与 DNS 照常，且**不会再被守护自动打开**。
4. **面板去掉重复项**。原来"无感智能分流"开关和"分流方式（智能/全局）"语义打架，现在合并成"本机怎么走"两个按钮，一键同时设好本机与热点。
5. **hosts 兜底改为开机 overlay**。Android 13 的解析走 netd，运行时 bind-mount `/system/etc/hosts` 基本不生效（实测 hosts 里写着真实 IP，`ping` 仍返回污染 IP），所以只写进模块的 `system/etc/hosts` 供开机生效；DoT 才是主路径。

> 注意：改完私人 DNS 后，Android 的 DNS 缓存里可能还留着旧的污染结果，**1~2 分钟会自然过期**，期间个别网站可能仍打不开，属正常现象。

## 三个内核的兼容情况

| 手机上的内核模块 | 隧道接口 | 本模块怎么接 | 国内外分流 |
| --- | --- | --- | --- |
| NetProxy（sing-box，v8.7.2） | `netproxy`（TUN 后端） | 策略路由把热点流量送进 TUN；面板「NetProxy 核心 → 切 TUN」可直接换后端 | TUN 规则 / eBPF `bypass_rule_set: ["geoip/cn"]` |
| Magic V2Ray（Xray-core，v3.4） | `xraytun0` | 策略路由送进 TUN（出口 SNAT） | Xray 路由规则（见下方配置建议） |
| Shellscaled（Tailscale，v1.104.7） | `tailscale0` | 策略路由 + MASQUERADE（Tailscale 必须） | 可选 `CN_DIRECT=1`，本地路由表做国内直连 |

> 优先级默认 `netproxy > xraytun0 > tailscale0`，但 `detect_vpn` 会**先看谁真正接管了默认路由**：同时开两个 VPN 时以实际出口为准，避免面板显示的与实际走的不一致。可用 `VPN_IF` 强制指定。
>
> 当前手机实测（2026-11-26）：NetProxy 已修复为可启动（eBPF 后端，无 TUN）、Tailscale 在跑（出口 `vps-la`），因此实际接管的是 `tailscale0`；要改用 NetProxy 出口，请在面板点「切 TUN」并关掉 Tailscale。

## 安装

模块已直接安装到手机 `/data/adb/modules/kernel-vpn-tether`，守护进程已在运行。重启后由 `service.sh` 自动拉起。

若要重新刷包：把本项目目录打包成 zip，在 Magisk / KernelSU / APatch 里作为模块安装。

临时调试（不刷模块）：

```sh
adb push bin/kvt.sh /data/local/tmp/kvt.sh
adb shell su -c 'sh /data/local/tmp/kvt.sh status'
adb shell su -c 'sh /data/local/tmp/kvt.sh on'
adb shell su -c 'sh /data/local/tmp/kvt.sh off'
```

## 用法

```
sh /data/adb/modules/kernel-vpn-tether/bin/kvt.sh status   # 看三个内核识别情况与规则
sh /data/adb/modules/kernel-vpn-tether/bin/kvt.sh on       # 立即应用一次
sh /data/adb/modules/kernel-vpn-tether/bin/kvt.sh off      # 撤销全部规则
sh /data/adb/modules/kernel-vpn-tether/bin/kvt.sh watch    # 守护模式（开机自动）
```

Magisk / KernelSU 模块页的"操作"按钮 = `status`。日志：`/data/adb/kvt.log`。

## 管理页面（v1.1 新增）

在 **KernelSU 管理器 → 模块 → Kernel VPN Tether → 打开模块页面**，可以看到一个中文管理页：

- 状态卡片：当前内核/隧道、热点接口与上游、守护进程、规则条数、国内直连、NetProxy 后端；
- 按钮：立即接管、停止接管、重启守护、刷新日志；
- 设置：内核优先级、强制接口、轮询秒数、国内直连、严格模式、出口 SNAT、绕开 offload、同口共享；保存后自动重启守护；
- 日志：最近 120 行实时文本。

页面只调用固定白名单命令（`bin/kvt-web`），不开放任意 shell。其他 root 管理器没有页面时，仍可用上面的命令行操作。

**面板就是两个开关 + 一个分流选择：**

| 控件 | 效果 |
| --- | --- |
| 🔘 共享 VPN 给热点 | 开=连热点的人走 VPN；关=热点正常上网。**热点开着时也能随时关**，守护不会自动开回来。关掉会记住上次分流方式，再开就恢复 |
| 🔘 无感智能分流 | 开=国内软件/网站走国内网络，YouTube/TikTok/Google 等国外软件自动走 VPN，全程不用手动切；关=本机所有网站都走 VPN |
| ⚡ 智能分流 / 🔒 全部走 VPN | 只在"共享"打开时有效：前者国内直连+连不上自动切 VPN，后者全走 VPN |

本机直连这个功能专门解决"开内核 VPN 后国内网站变慢"的问题。实测（2026-11-25，本机 tianxi.cn）：
- 关闭时：417 ms（绕道洛杉矶出口）
- 打开后：78 ms（直连腾讯云北京）
- 国外站（1.1.1.1 等）仍走 VPN，不受影响

实现：国内 IP 表写进专用路由表 1603，用优先级 12000 的 ip rule（IPv4+IPv6 都有）抢在 Tailscale 的 13001 之前命中，国内 IP 直接走 wlan0；没命中的（国外 IP）自然落到 VPN 表。**这就是无感分流的原理——VPN 常开，只把国内流量"捞"回直连。**

### 国内 IP 表来源（持续维护）

| 版本 | 数据源 | 数量 | 更新方式 |
| --- | --- | --- | --- |
| IPv4 | [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) `china.txt` | 6241 条 | 基于 BGP/ASN 分析，GitHub Actions 每日 CI 更新 |
| IPv6 | 同项目 `china6.txt` | 3447 条 | 同上 |

### IPv6 出口选择（保持 VPS IP 干净）

你的场景：**家里软路由没开 IPv6，手机蜂窝有真实 IPv6（240e:）**。所以国内 IPv6 走蜂窝物理网，**不经过 VPS**（VPS 只承载国外流量，出口 IP 保持干净）。

- 自动识别：模块会找"有全局 IPv6 + 有默认路由"的物理口（排除 Tailscale 的 fd7a: 和 link-local），当前选中 `rmnet_data6`。
- 国内 IPv4 仍走 wlan0（家里 WiFi，最快）。
- 强制指定：`V6_UPLINK=rmnet_data6` 写进 `/data/adb/kvt.conf`。
- 实测：国内 IPv6 DNS（2400:3200::1）ping 74ms，源地址是蜂窝的 `240e:44d:...`，完全没碰 VPS。

> 之前用的是 17mon 的 7456 条静态表（无 IPv6、更新不频繁），v1.4 起换成这个 BGP 数据源。它按 BGP 路由归类，比按 WHOIS 的库更准（能识别运营商托管但非自己注册的 IP）。
>
> 想更新表：从上面项目对应分支 `ip-lists` 下载 `china.txt` / `china6.txt` 覆盖 `bin/` 里同名文件，然后页面关开一次"无感智能分流"即可。

实测分流验证（2026-11-25）：

| 目标 | 走向 |
| --- | --- |
| 223.5.5.5（国内 DNS） | wlan0 直连 ✅ |
| 2400:3200::1（国内 IPv6 DNS） | rmnet_data6 蜂窝直连，源 240e:，不碰 VPS ✅ |
| 142.250.185.46（YouTube） | tailscale0 → VPN ✅ |
| 13.107.42.14（TikTok/微软） | tailscale0 → VPN ✅ |
| 1.1.1.1（Cloudflare） | tailscale0 → VPN ✅ |

行为与旧模块一致：**先开 VPN 再开热点**才会被代理；VPN 重连期间热点客户端断网而不回落到本地网；没开 VPN 时开热点就是普通热点；热点开着再开 VPN 会自动转为代理。

## 通用适配（v1.2）

不再写死三个模块。识别逻辑是**特征优先**：任何虚拟接口只要有 IPv4、且在任一策略路由表里持有 default 路由，就被认定为内核 VPN 隧道并接管。因此以下都能用：

Clash / Clash.Meta / Mihomo / sing-box / Xray / v2rayNG / NekoBox / WireGuard / OpenVPN / IPSec / Tailscale / ZeroTier / 未来新内核 VPN —— 只要它创建了 TUN 隧道。

- 页面「高级设置」里有个**指定内核隧道**下拉框，会自动列出手机上识别到的所有隧道（右侧显示"有默认路由"的更可靠）；也能留空自动选。
- 命令行等价：`sh kvt-web candidates` 看候选，`echo VPN_IF=xxx > /data/adb/kvt.conf` 强制指定。

## 配置文件 `/data/adb/kvt.conf`

```sh
VPN_IF=""                  # 强制指定隧道接口，如 xraytun0；留空=按优先级自动
CORES="netproxy xraytun0 tailscale0"
TABLE=1600                 # 热点策略路由表
CN_DIRECT=0                # 1=国内网段直连（Tailscale 这类全隧道用）
CNLIST=/data/adb/modules/kernel-vpn-tether/bin/cn-v4.txt
STRICT=0                   # 1=只要热点在、VPN 不在就断网
MASQ=1                     # 出口 SNAT，Tailscale 必须为 1
KILL_BPF=1                 # 摘掉 Android tc/eBPF tethering offload 旁路
INTERVAL=2
ALLOW_SAME_IF=0            # 热点口与上游同口时设为 1（少数机型）
TETHER_IF=""               # 手工指定热点接口
SHARE=1                    # 1=把 VPN 共享给热点；0=只做本机分流（面板第一个开关）
MODE=smart                 # smart=国内直连+其余走VPN；global=全部走VPN
LOCAL_CN=1                 # 1=本机也分流（面板"智能分流"开关）
REGION_AUTO=1              # 1=按 SIM 国家码自适应：在国外自动全部走 VPN，回国自动恢复
DNS_FIX=1                  # DNS 防污染总开关
DNS_MODE=dnat              # dnat=53 改送隧道上游（推荐）；dot=私人DNS；off=不处理
DNS_UPSTREAM=8.8.8.8       # 主上游
DNS_UPSTREAM_ALT="1.1.1.1 9.9.9.9"   # 主上游被封时依次尝试，全不通自动回退系统 DNS
```

## 国内外分流怎么配

- **NetProxy**：当前配置已有 `bypass_rule_set: ["geoip/cn"]`。若要用本模块的策略路由桥接（而不是 NetProxy 自带 shared），先运行 `sh setup-netproxy-tun.sh` 把后端从 eBPF 切到 TUN；脚本会备份 `inbound.json` 并支持回滚。
- **Magic V2Ray**：在 `/data/adb/magic_v2ray/config.v2.json` 的 `routing.rules` 里，把国内直连规则放在最后的 `tun-in -> proxy` 之前：

  ```json
  {"type":"field","ip":["geoip:cn"],"outboundTag":"direct"}
  ```

- **Tailscale / 其他全隧道**：设 `CN_DIRECT=1`。模块会把 `bin/cn-v4.txt`（7456 条中国 IPv4 CIDR）写进路由表 1601，并用 `fwmark` 只对热点流量生效；国内走物理出口（当前识别为 `wlan0`），国外走 `tailscale0`。切换网络时会自动重建。

## 真机验证结果（2026‑11‑25，XT2611‑1 / Android 16 / KernelSU）

| 项目 | 结果 |
| --- | --- |
| 内核识别 | `tailscale0` 正确选中；NetProxy eBPF 无 TUN 时给出提示 |
| 策略路由 | 表 1600 默认路由指向 `tailscale0`，mark `0x4b56`，规则 8050/8105 |
| 国内直连 | 7456 条 CIDR 正确指向 `192.168.5.2 dev wlan0`，规则 7900 |
| iptables | `KVT_MARK` / `KVT_FWD` / `KVT_NAT` 链正常挂载，出口 MASQUERADE |
| 清理 | `off` 后规则、链、路由表全部清空，不留残留 |
| 守护 | `setsid` 单实例常驻，2 秒轮询 |

国内 CIDR 来源：`17mon/china_ip_list`（见 `bin/cn-v4.txt`）。

## 已知限制

1. NetProxy 用 eBPF 后端时没有 TUN 接口，本模块无法桥接；要么切 TUN，要么在 NetProxy 里启用原生 `shared` 共享网络（它自带 geoip/cn 分流，且接口需填实际下游口，不能照抄默认 `wlan2`）。
2. `CN_DIRECT` 只做 IPv4；IPv6 在 VPN 无全局 IPv6 时会被 REJECT，客户端回落 IPv4。客户端若之前拿过 IPv6 租约，需"忘记网络"重连一次。
3. 同时开多个内核时按优先级选一个，不做逐连接多隧道负载。
4. 本模块不改本机 App 流量；三个内核各自的本机分流规则请分别在各自的 App/WebUI 里配置。

## 参考的开源项目

- [Fanju6/NetProxy-Magisk](https://github.com/Fanju6/NetProxy-Magisk) — sing-box 系统级透明代理，eBPF/TUN，GPL‑3.0，自带 geoip/cn 与 hotspot shared。
- [LIghtJUNction/MagicNet](https://github.com/LIghtJUNction/MagicNet) — 另一个 sing-box root 透明代理方案，MIT，支持 hotspot forwarding。
- [Mygod/VPNHotspot](https://github.com/Mygod/VPNHotspot) — 经典 VPN 热点共享 App（本身不做分流）。
- [matsuzaka-yuki/hotspot-proxy](https://github.com/matsuzaka-yuki/hotspot-proxy) — mihomo TUN + 热点 DNAT 的最小改动方案。

旧的 `vpn-tether` 模块（工作区 `D:/project/真我/vpn-tether/`）已按你的要求从手机删除；其 BPF offload 摘除、MASQ、IPv6 防泄漏、跟随意图等机制已被本模块继承。
