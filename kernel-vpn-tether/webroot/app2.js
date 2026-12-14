"use strict";

(() => {
  window.__app2Ready = true; // 诊断: app.js 已执行到此
  const PROGRAM = "/data/adb/modules/kernel-vpn-tether/bin/kvt-web";
  const $ = (id) => document.getElementById(id);
  const BOOL_KEYS = ["STRICT", "MASQ", "KILL_BPF"];
  let seq = 0, busy = false, toastTimer = null;

  function trusted() {
    // v4.1 放宽: 只要 ksu 桥接可用就信任。不再强制 origin===mui.kernelsu.org
    // (新版 KernelSU/其它管理器 origin 可能不同, 旧判断会导致整页卡在"预览模式/检测中")
    if (typeof window.ksu === "undefined") return false;
    return (typeof window.ksu.exec === "function") || (typeof window.ksu.spawn === "function");
  }
  function sq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

  function run(args, timeoutMs) {
    if (!trusted()) return Promise.reject(new Error("请在 KernelSU 管理器 → 模块里打开本页"));
    const cmd = PROGRAM + " " + args.map(sq).join(" ");
    const cbName = "kvt_cb_" + Date.now() + "_" + (++seq);
    return new Promise((resolve, reject) => {
      let stdout = "", settled = false, timer = null;
      const cleanup = () => { settled = true; if (timer) clearTimeout(timer); try { delete window[cbName]; } catch (_) {} };
      const finish = (errno) => {
        if (settled) return;
        cleanup();
        try {
          const r = JSON.parse(stdout.trim());
          if (Number(errno) !== 0 && r.ok) throw new Error("exit");
          resolve(r);
        } catch (_) { reject(new Error("无法解析模块返回")); }
      };
      const cb = function () {};
      cb.stdout = { emit(e, d) { if (e === "data" && typeof d === "string") stdout += d + "\n"; } };
      cb.stderr = { emit() {} };
      cb.emit = function (e, v) {
        if (e === "exit") finish(v);
        else if (e === "error" && !settled) { cleanup(); reject(new Error("root 桥接错误")); }
      };
      window[cbName] = cb;
      timer = setTimeout(() => { if (!settled) { cleanup(); reject(new Error("命令超时")); } }, timeoutMs || 20000);
      try {
        if (typeof window.ksu.spawn === "function") window.ksu.spawn(PROGRAM, JSON.stringify(args), "{}", cbName);
        else window.ksu.exec(cmd, "{}", cbName);
      } catch (e) { cleanup(); reject(e); }
    });
  }

  // 域名配置里可能有中文注释, 直接 JSON 传文本会被编码搞坏 → 统一 base64
  function b64enc(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64dec(b64) {
    const bin = atob(String(b64 || "").replace(/\s+/g, ""));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  function toast(msg, err) {
    const el = $("toast");
    el.textContent = msg; el.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), err ? 4000 : 2000);
  }

  // v3.0 网络体检: 所有值来自 kvt-web check 的现场实测, 不读缓存
  function setCheck(id, cls, text) {
    // id 指向的是 <b> 元素本身(不是 .check-row 行), 直接更新它;
    // 颜色要加到父级 .check-row 才有左边圆点变色效果。
    const el = $(id);
    if (!el) return;
    const row = el.closest ? (el.closest(".check-row") || el) : el;
    row.classList.remove("ok", "warn", "err");
    if (cls) row.classList.add(cls);
    el.textContent = text;
  }
  // v4.2: 体检直接用 status 已返回的 ck* 字段渲染, 不再单独调 check(WebUI下check会卡)
  function renderCheck(r) {
    if (!r) return;
    const daemon = Number(r.ckDaemon) === 1;
    setCheck("ck-daemon", daemon ? "ok" : "err", daemon ? "运行中" : "未运行");
    const tunok = Number(r.ckTunok) === 1;
    // v7.40.4: 接口在 ≠ 隧道能用。切到蜂窝后出口节点可能连不上 → 国外全断但面板全绿。
    const tprobe = Number(r.tunProbe);
    const tdead = tunok && tprobe === 0;
    setCheck("ck-tunnel", !tunok ? "warn" : (tdead ? "warn" : "ok"),
      (r.tunnel && r.tunnel !== "-" ? r.tunnel : "未检测到") +
      (!tunok ? " · 未接管/无VPN" : (tdead ? " · 隧道不通（出口节点连不上）" : " · 出口正常")));
    // v7.40.3: 原生态(没 VPN / 已降级)时不再标红「表异常」「未走 VPN」——那是设计行为
    const nat = Number(r.ckNative) === 1;
    const cnok = Number(r.ckCnok) === 1;
    setCheck("ck-cn", cnok ? "ok" : "err",
      nat ? "原生态 · 不走 VPN" : ("v4 " + (r.ipv4 || 0) + " / v6 " + (r.ipv6 || 0) + " 条" + (cnok ? " · 已生效" : " · 表异常")));
    setCheck("ck-cnpath", Number(r.ckCnpath) === 1 ? "ok" : "err", Number(r.ckCnpath) === 1 ? "国内 IP 走国内网" : "国内 IP 疑似走 VPN");
    setCheck("ck-gwpath", nat ? "ok" : (Number(r.ckGwpath) === 1 ? "ok" : "warn"),
      nat ? "原生态 · 直连" : (Number(r.ckGwpath) === 1 ? "国外 IP 走 VPN" : "国外 IP 未走 VPN"));
    const appok = Number(r.ckAppok) === 1;
    setCheck("ck-app", appok ? "ok" : "warn", appok ? ((r.ckApprule || 0) + " 个应用直连生效") : "无应用直连规则");
    const dnsok = Number(r.ckDnsok) === 1;
    setCheck("ck-dns", dnsok ? "ok" : "warn", dnsok ? ("解析正常 " + (r.ytIP || "")) : "解析异常/未保护");
    const fo = Number(r.ckFo) === 1;
    setCheck("ck-fo", fo ? "warn" : "ok", fo ? "降级中·走原生网络" : "正常分流");
    const foot = $("check-foot");
    if (foot) foot.textContent = fo
      ? "VPN/依赖异常，已自动降级到 WiFi/蜂窝原生网络（能正常上网）；恢复后自动接管。"
      : "国内网站走国内网、国外走 VPN，任一项变红点「一键修复」即可。";
  }
  async function checkLoad(quiet) {
    // 优先用最近一次 status 数据渲染; 没有就拉一次 status(不调 check)
    try {
      let r = window.__lastStatus;
      if (!r) { r = await run(["status"], 15000); window.__lastStatus = r; }
      if (!r || !r.ok) throw new Error("体检数据不足");
      renderCheck(r);
    } catch (e) {
      ["ck-daemon","ck-tunnel","ck-cn","ck-cnpath","ck-gwpath","ck-app","ck-dns","ck-fo"].forEach((id) => {
        setCheck(id, "err", "读取失败");
      });
      const foot = $("check-foot");
      if (foot) foot.textContent = "体检失败：" + e.message;
      if (!quiet) toast(e.message, true);
    }
  }

  // v3.1 内核VPN模式: 加载下拉(自动识别 + 已安装VPN + 关闭)
  let vmItems = [];
  async function vmLoad() {
    const sel = $("vpn-mode-select");
    if (!sel) return;
    try {
      const r = await run(["candidates"]);
      if (!r.ok) throw new Error("读取内核VPN列表失败");
      vmItems = r.items || [];
      sel.innerHTML = "";
      vmItems.forEach((it) => {
        const o = document.createElement("option");
        o.value = it.value;
        let label = it.label;
        if (it.value !== "auto" && it.value !== "off" && !it.installed) label += "（未安装）";
        else if (it.running) label += " ●";
        o.textContent = label;
        o.disabled = (it.value !== "auto" && it.value !== "off" && !it.installed);
        sel.appendChild(o);
      });
    } catch (e) { toast(e.message, true); }
  }

  function render(r) {
    const sharing = Number(r.share) === 1;
    const abroad = !!r.region && r.region !== "cn" && r.region !== "unknown" && Number(r.regionAuto) !== 0;
    const localcn = Number(r.localCN) === 1 && !abroad;
    const dnsOn = Number(r.dnsFix) === 1;

    // v7.36: 如实反映 USB 共享的三种状态
    //   usbState=1  USB共享口存在且被接管(电脑走VPN)
    //   usbState=0  USB共享口存在但没接管(电脑走普通网络)
    //   usbState=-1 没有USB共享口
    const usbTether = Number(r.usbtether) === 1;
    const usbState = Number(r.usbState);
    $("usbtether-toggle").classList.toggle("on", usbTether);
    let usbDesc;
    if (!usbTether) {
      usbDesc = usbState >= 0
        ? "关 — USB 共享已开但不接管（电脑走普通网络，插拔数据线不影响本机分流）"
        : "关 — 不接管 USB 口，插拔数据线不影响本机分流";
    } else if (usbState === 1) {
      usbDesc = "开 — 已接管，电脑通过 USB 走 " + (r.tunnel || "VPN");
    } else if (usbState === 0) {
      usbDesc = "开 — USB 共享口在，但还没被接管（等守护刷新，最迟 20 秒）";
    } else {
      usbDesc = "开 — 未检测到 USB 共享口，请在系统「热点与共享」里打开 USB 网络共享";
    }
    $("usbtether-desc").textContent = usbDesc;

    $("share-toggle").classList.toggle("on", sharing);
    $("share-desc").textContent = sharing
      ? "开 — 连你热点的人走 " + (r.tunnel || "VPN")
      : "关 — 只停热点共享，本机分流与 DNS 照常";

    $("smart-toggle").classList.toggle("on", localcn);
    $("smart-desc").textContent = abroad
      ? "人在 " + r.region + "：已自动全部走 VPN（回国自动恢复）"
      : (localcn
        ? "开 — 国内直连，其余全部走 VPN"
        : "关 — 所有流量都走全局 VPN");

    // v3.1 内核VPN模式: 下拉选中 + 当前识别到的隧道
    const vm = String(r.vpnMode || "auto");
    const sel = $("vpn-mode-select");
    if (sel) sel.value = vm;
    const curTag = $("vm-current");
    if (curTag) {
      curTag.textContent = vm === "off" ? "已关闭" : (r.tunnel && r.tunnel !== "-" ? r.tunnel : "-");
      curTag.className = "count" + (vm === "off" ? "" : " vm-current-tag");
    }
    const vmDesc = $("vm-desc");
    if (vmDesc) {
      const chosen = vmItems.find((x) => x.value === vm);
      const name = chosen ? chosen.label : vm;
      if (vm === "off") vmDesc.textContent = "关 — 手机走原生 WiFi/蜂窝网络，不经任何 VPN";
      else if (vm === "auto") vmDesc.textContent = "自动识别 — 当前匹配 " + (r.core || r.tunnel || "VPN") + (r.tunnel && r.tunnel !== "-" ? "（" + r.tunnel + "）" : "");
      else vmDesc.textContent = "指定 — " + name + (r.tunnel && r.tunnel !== "-" ? " · 出口 " + r.tunnel : " · 等待内核启动");
    }

    $("dns-toggle").classList.toggle("on", dnsOn);
    // pnMode = 配置里的 DNS_MODE。off 表示不劫持 53, 交给隧道自带 MagicDNS,
    // 这时还显示 "走 8.8.8.8" 就是骗人(而且 8.8.8.8:53 会被出口节点拦)。
    const pnOff = String(r.pnMode || "") === "off";
    $("dns-desc").textContent = dnsOn
      ? (pnOff
          ? "开 — 查询经 VPN 隧道内 MagicDNS 解析，运营商看不到明文"
          : "开 — 解析统一走 " + (r.dnsUpstream && r.dnsUpstream !== "-" ? r.dnsUpstream : "8.8.8.8") + "，不通自动换备用")
      : "关 — 使用系统默认 DNS（可能被污染）";

    // 国内 IP 表: 条数以文件为准, 关掉分流也能看到表有多大
    const n4 = Number(r.ipv4 || 0), n6 = Number(r.ipv6 || 0), eff = Number(r.localCNRoutes || 0);
    if ($("ip-total")) $("ip-total").textContent = (n4 + n6).toLocaleString() + " 条";
    if ($("upd-hint")) {
      $("upd-hint").textContent = "IPv4 " + n4.toLocaleString() + " 条 · IPv6 " + n6.toLocaleString() + " 条"
        + (eff > 0 ? " · 已生效 " + eff.toLocaleString() + " 条" : " · 当前未启用");
    }

    // NetProxy 核心: 一个开关。开着 = 核心在跑(本模块要共享热点就必须 TUN 后端)
    if ($("np-desc")) {
      const st = r.npState || "stopped", be = r.netproxy || "-";
      const run = st === "running" || st === "ready";
      let t;
      if (be === "none") t = "未安装（只用别的 VPN 也可以）";
      else if (run) {
        if (r.tunnel && r.tunnel !== "netproxy") {
          t = "开 — 核心在跑，但当前出口是 " + r.tunnel + "（两个 VPN 只走一个）";
        } else {
          t = "开 — " + (be === "tun" ? "TUN 后端，热点共享可用" : "eBPF 后端，共享热点要切 TUN");
        }
      } else if (st === "stopped") t = "关 — 要用它时打开这个开关";
      else t = "状态 " + st + "，关掉再打开可重试";
      $("np-desc").textContent = t;
      if ($("np-toggle")) {
        $("np-toggle").classList.toggle("on", run);
        $("np-toggle").disabled = be === "none";
      }
    }

    $("v-core").textContent = r.core || "-";
    $("v-tethers").textContent = r.tethers === "未检测到" ? "未开" : (r.tethers || "未开");
    if ($("v-dns")) {
      const yt = (r.ytIP || "").trim();
      // v3.7: 优先用 status 同步返回的 dnsState(准确); 异步 dnsdiag 仅作兜底
      const ds = r.dnsState ? { state: r.dnsState, realIP: r.realIP, sysIP: yt } : (window.__dnsDiag || {});
      const hasIP = !!yt && yt !== "-";
      // Google 真实网段
      const clean = /^(142\.25[0-9]\.|172\.2[0-9]{2}\.|216\.58\.|74\.125\.|108\.177\.|64\.233\.)/.test(yt);
      let txt, cls, reason, action;
      if (!dnsOn) {
        txt = "关闭"; cls = ""; reason = "DNS 防污染未开启"; action = "打开上面的「DNS 防污染」开关";
      } else if (ds.state === "no_network") {
        // 科学网络不通(DoH 拿不到真IP) —— 关键区分!
        txt = "当前无科学网络"; cls = "v-err";
        reason = "检测不到可用的国外网络（海外 DNS 无法连接）。这不是 DNS 污染，是外网通道没通。";
        action = "请先确认 VPN（Tailscale / NetProxy / V2Ray）已开启并连上；或检查软路由 VPN。外网通了 DNS 才会干净。";
      } else if (ds.state === "polluted" || (!clean && hasIP)) {
        txt = "被污染"; cls = "v-warn";
        reason = "外网是通的（拿到真实 IP " + (ds.realIP || "?") + "），但手机系统把域名解析成了假 IP " + (ds.sysIP || yt) + "。";
        action = "点「一键修复」清理解析缓存并切到干净 DNS。" + (ds.privateDns === "hostname" ? "（注意：当前私人 DNS 可能无效，修复会重新选择）" : "");
      } else if (clean || ds.state === "protected") {
        txt = "已保护 ✓"; cls = "v-ok"; reason = "国外域名解析到真实 IP，账号安全。"; action = "";
      } else {
        txt = "解析失败"; cls = "v-err"; reason = "域名暂时解析不出来。"; action = "点「一键修复」或检查网络。";
      }
      $("v-dns").textContent = txt;
      $("v-dns").title = reason || (hasIP ? ("YouTube 实际解析: " + yt) : "");
      $("v-dns").className = cls;
      window.__dnsReason = reason; window.__dnsAction = action;

      // 常驻修复条跟着状态走: 异常时立刻变红并给原因, 但位置不动(不用找)
      const bar = $("btn-heal-top");
      if (bar && !busy) {
        const badNow = dnsOn && !clean;
        if (badNow) {
          bar.classList.remove("ok");
          bar.classList.add("err");
          if ($("heal-sub")) $("heal-sub").textContent =
            (ds.state === "no_network")
              ? "当前无科学网络 —— 请先打开 VPN，不是 DNS 问题"
              : (window.__dnsReason || "DNS 异常") + " " + (window.__dnsAction || "");
          if ($("heal-go")) $("heal-go").textContent = ds.state === "no_network" ? "去开 VPN" : "立即修复";
        } else if (!bar.classList.contains("err") && !bar.classList.contains("ok")) {
          if ($("heal-sub")) $("heal-sub").textContent = "上不了外网、DNS 变红、域名定向失效时点这里，全程在手机上完成";
          if ($("heal-go")) $("heal-go").textContent = "开始修复";
        }
      }

      // 只有真异常才亮警示条: 状态文字与颜色必须一致, 不能"已保护 ⚠"
    }
    // 出差提示: SIM 不是中国 → 说明已自动切"全部走VPN", 不擅自改用户的设置
    if ($("notice")) {
      const n = $("notice");
      if (r.region && r.region !== "cn" && r.region !== "unknown") {
        n.textContent = "检测到你在国外（" + r.region + "）：已自动设为全部走 VPN，国内直连临时关闭，回国后自动恢复。";
        n.classList.remove("hidden");
      } else if (trusted()) {
        n.classList.add("hidden");
      }
    }
    renderCheck(r); // v4.2 每次 refresh 同步渲染体检(用status数据)
  }

  // v3.7 DNS 权威诊断: 区分"无科学网络"/"被污染"/"已保护"
  async function dnsDiagLoad() {
    try {
      const r = await run(["dnsdiag"], 12000);
      if (r.ok) window.__dnsDiag = r;
    } catch (e) { /* 诊断失败不影响主状态 */ }
  }

  // v3.4 流量定向模拟: 读取 / 保存 / 开关
  // 域名定向: 读取 / 保存
  async function domLoad() {
    if (!$("dom-text")) return;
    try {
      const r = await run(["domget"], 20000);
      if (!r.ok) throw new Error(r.error || "读取失败");
      $("dom-text").value = b64dec(r.text);
      if ($("dom-count")) $("dom-count").textContent = String(Number(r.dom || 0));
      await domStatLoad();
      renderRules();
    } catch (e) { toast(e.message, true); }
  }

  // ---- 域名定向: 网口列表 / 规则列表 ----
  // 每个网口单列出来, 用户只要填域名再选一个出口
  const FIXED_CH = [
    { name: "vpn", label: "当前 VPN 隧道" },
    { name: "wlan", label: "WiFi（自动选）" },
    { name: "cell", label: "蜂窝（自动选）" },
    { name: "block", label: "拒绝（不让它连）" },
    { name: "direct", label: "不干预（走普通分流）" }
  ];
  let IFACES = [];
  // 每个域名的实际生效情况: 域名 → { ok:true/false, ip:"1.2.3.4" }
  // 由 kvt-web domstat 读 /data/adb/kvt-dom.status 得到
  let DOMSTAT = {};

  function chLabel(ch) {
    const f = FIXED_CH.find((x) => x.name === ch);
    if (f) return f.label;
    const i = IFACES.find((x) => x.name === ch);
    return i ? (i.label + " · " + ch) : ch;
  }

  function parseRules() {
    const lines = ($("dom-text").value || "").split(/\r?\n/);
    const out = [];
    lines.forEach((ln, idx) => {
      const s = ln.trim();
      if (!s || s.charAt(0) === "#") return;
      const i = s.indexOf("=");
      if (i < 1) return;
      const dom = s.slice(0, i).trim(), ch = s.slice(i + 1).trim();
      if (dom && ch) out.push({ idx, dom, ch });
    });
    return out;
  }

  function ruleStat(r) {
    const ds = r.dom.split(",").map((s) => s.trim()).filter(Boolean);
    let ok = 0, bad = 0, unknown = 0;
    ds.forEach((d) => {
      const s = DOMSTAT[d];
      if (!s) unknown++;
      else if (s.ok) ok++;
      else bad++;
    });
    return { ok, bad, unknown, total: ds.length || 1 };
  }

  function renderRules() {
    const box = $("dom-rules");
    if (!box) return;
    const rs = parseRules();
    box.innerHTML = "";
    if (!rs.length) {
      box.innerHTML = '<p class="hint">还没有规则。上面填域名、选出口，回车就生效。</p>';
      return;
    }
    rs.forEach((r) => {
      const st = ruleStat(r);
      const row = document.createElement("div");
      row.className = "rule" + (st.bad > 0 && st.ok === 0 ? " bad" : "");
      const d = document.createElement("span");
      d.className = "rule-dom";
      d.textContent = r.dom.split(",").join(" , ");
      d.title = r.dom;
      const a = document.createElement("span");
      a.className = "rule-ch";
      a.textContent = chLabel(r.ch);
      // 状态: 一组多域名时告诉用户"几个通了、几个在等它自己恢复"
      let stEl = null;
      if (st.ok > 0 || st.bad > 0) {
        stEl = document.createElement("span");
        stEl.className = "rule-st " + (st.ok > 0 ? "ok" : "bad");
        stEl.textContent = st.ok > 0
          ? "生效 " + st.ok + "/" + st.total
          : "暂不通，自动重试";
        stEl.title = r.dom.split(",").map((x) => x.trim()).filter(Boolean)
          .map((x) => {
            const s = DOMSTAT[x];
            return x + " → " + (s ? (s.ok ? "生效 " + (s.ip || "") : "未通" + (s.ip ? "（" + s.ip + "）" : "")) : "未应用");
          }).join("\n");
      }
      const x = document.createElement("button");
      x.type = "button"; x.className = "rule-del"; x.textContent = "×"; x.title = "删除";
      x.addEventListener("click", () => { removeRuleLine(r.idx); });
      row.appendChild(d); row.appendChild(a);
      if (stEl) row.appendChild(stEl);
      row.appendChild(x);
      box.appendChild(row);
    });
  }

  async function domStatLoad() {
    try {
      const r = await run(["domstat"], 20000);
      if (!r.ok) return;
      const txt = r.text ? b64dec(r.text) : "";
      const m = {};
      txt.split(/\r?\n/).forEach((ln) => {
        const p = ln.split("|");
        if (p.length < 3 || !p[0]) return;
        m[p[0]] = { ok: p[2] === "ok", ip: p[3] || "" };
      });
      DOMSTAT = m;
    } catch (e) { /* 状态读不到不影响规则生效 */ }
  }

  // ---- 应用直连(按 UID 把 App 的流量拉回物理网) ----
  // 场景: 闲鱼/淘宝解析到阿里海外节点(155.102.x/47.246.x), 不在国内表里就被判成
  // 国外流量走 VPN, 出口 IP 变成海外 → 服务端风控拒绝登录。按 App 分流最可靠。
  const APP_PRESET = [
    { pkg: "com.taobao.idlefish", name: "闲鱼" },
    { pkg: "com.taobao.taobao", name: "淘宝" },
    { pkg: "com.eg.android.AlipayGphone", name: "支付宝" },
    { pkg: "com.tencent.mm", name: "微信" },
    { pkg: "com.jingdong.app.mall", name: "京东" },
    { pkg: "com.sankuai.meituan", name: "美团" },
    { pkg: "com.ss.android.ugc.aweme", name: "抖音" },
    { pkg: "com.unionpay", name: "云闪付" },
    { pkg: "cmb.pb", name: "招商银行" },
    { pkg: "com.icbc", name: "工商银行" }
  ];
  const APP_NAME = {};
  APP_PRESET.forEach((x) => { APP_NAME[x.pkg] = x.name; });
  // v4.9: 常见App包名→中文/通用名称映射(显示名称用, 不显示包名)
  Object.assign(APP_NAME, {
    "com.whatsapp":"WhatsApp", "com.whatsapp.w4b":"WhatsApp Business",
    "org.telegram.messenger":"Telegram", "com.radolyn.ayugram":"Ayugram(电报)",
    "org.telegram.plus":"Telegram Plus", "tw.nekomimi.nekogram":"Nekogram",
    "jp.naver.line.android":"LINE", "com.linecorp.line":"LINE",
    "com.tencent.mm":"微信", "com.tencent.mm.ui":"微信",
    "com.eg.android.AlipayGphone":"支付宝", "com.taobao.taobao":"淘宝",
    "com.taobao.idlefish":"闲鱼", "com.alibaba.android.rimet":"钉钉",
    "com.jd.jdfinance":"京东", "com.jingdong.app.mall":"京东",
    "com.tencent.mobileqq":"QQ", "com.tencent.tim":"TIM",
    "com.ss.android.ugc.aweme":"抖音", "com.ss.android.article.news":"今日头条",
    "com.ss.android.article.video":"西瓜视频", "com.xunmeng.pinduoduo":"拼多多",
    "com.sina.weibo":"微博", "com.baidu.BaiduMap":"百度地图",
    "com.autonavi.minimap":"高德地图", "com.tencent.hunyuan.angelslim":"混元",
    "com.zing.zalo":"Zalo", "com.zalocn":"Zalo CN", "com.zalocent.probe":"Zalo",
    "com.twitter.android":"X(Twitter)", "com.facebook.katana":"Facebook",
    "com.instagram.android":"Instagram", "com.youtube.android":"YouTube",
    "com.google.android.youtube":"YouTube", "com.google.android.gm":"Gmail",
    "com.google.android.apps.maps":"Google 地图", "com.google.android.apps.bard":"Gemini",
    "com.openai.chatgpt":"ChatGPT", "com.microsoft.copilot":"Copilot",
    "com.netflix.mediaclient":"Netflix", "com.spotify.music":"Spotify",
    "com.termux":"Termux", "com.fanjv.netproxy":"NetProxy",
    "com.huskydg.magicv2ray":"Magic V2Ray", "com.tailscale.ipn":"Tailscale",
    "com.android.bankabc":"农业银行", "com.motorola.cn.wallet":"摩托罗拉钱包",
    "com.kugou.android.lite":"酷狗音乐", "com.phoenix.read":"凤凰新闻",
    "org.zwanoo.android.speedtest":"Speedtest", "com.vnpay.bidv":"BIDV",
    "com.trim.app":"Trim", "com.wandoujia.phoenix2":"豌豆荚",
    "com.languagedrops.drops.international":"Drops", "moe.nb4a":"哔哩哔哩(国际)",
    "com.google.android.apps.translate":"翻译", "com.google.android.gm":"邮箱Gmail",
    "com.google.android.apps.maps":"谷歌地图", "com.google.android.googlequicksearchbox":"谷歌搜索",
    "com.google.android.apps.authenticator2":"验证器", "com.google.android.calendar":"日历",
    "com.google.android.youtube":"油管YouTube", "com.whatsapp":"WhatsApp",
    "com.facebook.katana":"脸书", "com.instagram.android":"照片墙Ins",
    "com.spotify.music":"声田", "com.netflix.mediaclient":"网飞",
    "com.grabtaxi.passenger":"Grab打车", "com.aliyun.tongyi":"通义千问",
    "com.deepseek.chat":"DeepSeek", "com.openai.chatgpt":"ChatGPT",
    "com.tmri.app.main":"交管12123", "com.coolapk.market":"酷安",
    "com.dragon.read":"番茄小说", "cmb.pb":"招商银行",
    "com.csii.mobilebank":"云南农信", "cn.gov.chinatax.gt4.app":"电子税务局"
  });
  // 未命中映射时, 从包名智能推断可读名称(取末段并转首字母大写)
  function appDisplayName(pkg) {
    // v5.1: 内置中文映射优先(微信/闲鱼等准确), 其次APK提取名, 最后包名末段推断
    if (APP_NAME[pkg]) return APP_NAME[pkg];
    if (window.APP_NAMES && window.APP_NAMES[pkg]) return window.APP_NAMES[pkg];
    const seg = (pkg || "").split(".").pop() || pkg;
    return seg.charAt(0).toUpperCase() + seg.slice(1).replace(/_/g, " ");
  }
  // 搜索文本: 中文名+APK提取名+包名末段+完整包名, 全部纳入(搜"微信"能命中WeChat)
  function appSearchText(pkg) {
    const apk = (window.APP_NAMES && window.APP_NAMES[pkg]) || "";
    const parts = [APP_NAME[pkg] || "", isBadName(apk) ? "" : apk,
      (pkg || "").split(".").pop() || "", pkg || ""];
    return parts.join(" ").toLowerCase();
  }

  // v5.3: 内置名称库(中文映射+APK名称), 供"未扫描也能按名称搜索"
  function isBadName(n) {
    if (!n) return true;
    return /^@/.test(n) || /^(sign-in required|install google play services|null|unknown)$/i.test(n);
  }
  function builtinAppList() {
    const seen = Object.create(null), arr = [];
    const put = (pkg, name) => {
      if (!pkg || seen[pkg]) return;
      seen[pkg] = 1;
      arr.push({ pkg: pkg, name: isBadName(name) ? "" : name });
    };
    Object.keys(window.APP_NAMES || {}).forEach((pkg) => put(pkg, window.APP_NAMES[pkg]));
    Object.keys(APP_NAME).forEach((pkg) => put(pkg, APP_NAME[pkg]));
    return arr;
  }

  let APP_ON = [];    // 已启用(顺序即配置文件顺序)
  let APP_ST = {};    // 包名 → {uid, ok, iface, note}
  let APP_ALL = null; // 扫描结果 [{pkg, uid}]

  function appText() {
    return APP_ON.length ? APP_ON.join("\n") + "\n" : "# 应用直连: 一行一个包名\n";
  }

  async function appLoad() {
    try {
      const r = await run(["appget"], 20000);
      if (!r.ok) throw new Error(r.error || "读取失败");
      APP_ON = [];
      b64dec(r.text || "").split(/\r?\n/).forEach((ln) => {
        const s = ln.trim();
        if (!s || s.charAt(0) === "#") return;
        APP_ON.push(s.split("=")[0].trim());
      });
      APP_ST = {};
      b64dec(r.stat || "").split(/\r?\n/).forEach((ln) => {
        const p = ln.split("|");
        if (!p[0]) return;
        APP_ST[p[0]] = { uid: p[1], ok: p[2] === "ok", iface: p[3], note: p[4] };
      });
      if ($("app-count")) $("app-count").textContent = String(Number(r.apps || 0));
      renderApps();
    } catch (e) { /* 读不到就保持空列表 */ }
  }

  async function appSave() {
    const r = await run(["appsave", b64enc(appText())], 60000);
    if (!r.ok) throw new Error(r.error || "保存失败");
    if ($("app-count")) $("app-count").textContent = String(Number(r.apps || 0));
    await appLoad();
    return Number(r.apps || 0);
  }

  async function appToggle(pkg) {
    if (busy) return;
    const i = APP_ON.indexOf(pkg);
    if (i >= 0) APP_ON.splice(i, 1); else APP_ON.push(pkg);
    busy = true;
    try {
      const n = await appSave();
      toast(i >= 0 ? "已取消「" + appDisplayName(pkg) + "」" : "已生效，" + n + " 个应用走直连");
    } catch (e) { toast(e.message, true); }
    busy = false;
  }

  function renderApps() {
    const box = $("app-preset");
    if (box) {
      box.innerHTML = "";
      APP_PRESET.forEach((x) => {
        const c = document.createElement("span");
        c.className = "chip preset" + (APP_ON.indexOf(x.pkg) >= 0 ? " on" : "");
        c.textContent = x.name;
        c.title = x.pkg;
        c.addEventListener("click", () => appToggle(x.pkg));
        box.appendChild(c);
      });
    }
    const rl = $("app-rules");
    if (rl) {
      rl.innerHTML = "";
      if (!APP_ON.length) {
        rl.innerHTML = '<p class="hint">还没有应用。点上面的名字（闲鱼/淘宝/支付宝…）就生效，也可以扫描已装应用。</p>';
      }
      APP_ON.forEach((pkg) => {
        const st = APP_ST[pkg];
        const row = document.createElement("div");
        row.className = "rule" + (st && !st.ok ? " bad" : "");
        const d = document.createElement("span");
        d.className = "rule-dom";
        d.textContent = appDisplayName(pkg);
        d.title = appDisplayName(pkg) + (st && st.uid ? "  (uid=" + st.uid + ")" : "");
        const s = document.createElement("span");
        s.className = "rule-st " + (st ? (st.ok ? "ok" : "bad") : "ok");
        s.textContent = st ? (st.ok ? "直连 " + (st.iface || "") : (st.note || "未生效")) : "未应用";
        const x = document.createElement("button");
        x.type = "button"; x.className = "rule-del"; x.textContent = "×"; x.title = "取消";
        x.addEventListener("click", () => appToggle(pkg));
        row.appendChild(d); row.appendChild(s); row.appendChild(x);
        rl.appendChild(row);
      });
    }
    renderAppList();  // v5.4: 无扫描时也渲染一次, 显示搜索提示
  }

  function renderAppList() {
    const box = $("app-all");
    if (!box) return;
    const q = (($("app-search") && $("app-search").value) || "").trim().toLowerCase();
    // v5.3: 未扫描时也能按名称搜内置库; 扫描后优先用扫描结果(带uid)
    let src = APP_ALL;
    if (!src || !src.length) src = builtinAppList().map((x) => ({ pkg: x.pkg, uid: "" }));
    if (!q && (!APP_ALL || !APP_ALL.length)) {
      box.innerHTML = '<div class="approw"><div class="nm"><b>输入软件名称搜索，或点“扫描已装应用”</b></div></div>';
      return;
    }
    box.innerHTML = "";
    let n = 0;
    // v7.2: 统计重名 —— 不同包名若显示同一个名称, 在括号里补包名以区分
    const nameCount = {};
    src.forEach((it) => { const k = appDisplayName(it.pkg); nameCount[k] = (nameCount[k] || 0) + 1; });
    src.forEach((it) => {
      if (q && appSearchText(it.pkg).indexOf(q) < 0) return;
      if (n++ > 300) return;
      let nm = appDisplayName(it.pkg);
      if (nameCount[nm] > 1) nm += "  (" + it.pkg + ")";   // 重名时标注包名
      const row = document.createElement("div");
      row.className = "approw";
      const info = document.createElement("div");
      info.className = "nm";
      const b = document.createElement("b");
      b.textContent = nm;   // v5.3: 中文名优先, 只显示软件名称
      info.appendChild(b);
      const btn = document.createElement("button");
      btn.type = "button"; btn.className = "mini";
      btn.textContent = APP_ON.indexOf(it.pkg) >= 0 ? "已直连" : "直连";
      btn.addEventListener("click", () => appToggle(it.pkg));
      row.appendChild(info); row.appendChild(btn);
      box.appendChild(row);
    });
    if (!n) box.innerHTML = '<div class="approw"><div class="nm"><b>没有匹配的应用</b></div></div>';
  }

  async function appScan() {
    const btn = $("btn-appscan");
    if (busy) return;
    busy = true;
    if (btn) { btn.disabled = true; btn.textContent = "扫描中…"; }
    try {
      // v5.8: 借鉴 ADKiller —— 用 KernelSU WebUI 原生 packageManager API 动态读取
      // 全部已装应用的真实名称(appLabel): 100%覆盖、新装App立即可按名搜到,
      // 无需维护静态映射表。拿不到(老管理器/非KSU环境)时降级回原有 applist 后端。
      const withTimeout = (p, ms) => Promise.race([
        p, new Promise((_, rej) => setTimeout(() => rej(new Error("读取超时")), ms))
      ]);
      let arr = null, viaKsu = false;
      const ksu = (typeof window.ksu !== "undefined" && window.ksu &&
        typeof window.ksu.listPackages === "function" &&
        typeof window.ksu.getPackagesInfo === "function") ? window.ksu : null;
      if (ksu) {
        try {
          const pkgs = JSON.parse(await withTimeout(ksu.listPackages("all"), 15000));
          // v7.2: 去重 —— listPackages("all") 在多用户/work profile 下会返回重复包名,
          // 导致同一个 App(如 KernelSU)在列表里出现两次。
          const list = [...new Set((Array.isArray(pkgs) ? pkgs : [])
            .filter((p) => /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$/.test(p)))];
          const labelMap = new Map();
          const systemSet = new Set();   // v6.6: 记录系统App, 列表里不显示
          // ADKiller 同款: 每批 80 个串行取详情, 避免一次请求过大
          for (let i = 0; i < list.length; i += 80) {
            try {
              const info = JSON.parse(await withTimeout(
                ksu.getPackagesInfo(JSON.stringify(list.slice(i, i + 80))), 15000));
              if (Array.isArray(info)) info.forEach((it) => {
                if (it && it.packageName) {
                  labelMap.set(it.packageName, String(it.appLabel || ""));
                  // isSystem=true 是系统预装App, 不显示(用户只需管理自己装的)
                  if (it.isSystem === true || it.isSystem === 1 ||
                      it.system === true || it.system === 1) systemSet.add(it.packageName);
                }
              });
            } catch (_) { /* 单批失败跳过, 其余照常 */ }
          }
          // 真实名称并入名称库 → appDisplayName/appSearchText 立即生效
          labelMap.forEach((label, pkg) => {
            if (label && !isBadName(label)) window.APP_NAMES[pkg] = label;
          });
          arr = list.filter((p) => !systemSet.has(p))
                    .map((p) => ({ pkg: p, uid: "", label: labelMap.get(p) || "" }));
          viaKsu = arr.length > 0;
        } catch (_) { arr = null; }   // API 异常 → 走降级
      }
      if (!arr || !arr.length) {
        // 降级: 原有后端命令(包名+UID, 名称靠内置静态表)
        const r = await run(["applist"], 30000);
        if (!r.ok) throw new Error(r.error || "扫描失败");
        arr = [];
        b64dec(r.text || "").split(/\r?\n/).forEach((ln) => {
          const p = ln.split("|");
          // v7.2: 后端也可能返回重复包名, 去重(保留第一次)
          if (p[0] && !arr.some((x) => x.pkg === p[0])) arr.push({ pkg: p[0], uid: p[1] });
        });
      }
      const hasName = (p) => !!(APP_NAME[p] || window.APP_NAMES[p]);
      arr.sort((a, b) => ((hasName(a.pkg) ? 0 : 1) - (hasName(b.pkg) ? 0 : 1)) ||
        a.pkg.localeCompare(b.pkg));
      APP_ALL = arr;
      if ($("app-all")) $("app-all").classList.remove("hidden");
      if ($("app-search")) $("app-search").classList.remove("hidden");
      renderAppList();
      toast("找到 " + arr.length + " 个应用" + (viaKsu ? "（含真实名称）" : ""));
    } catch (e) { toast(e.message, true); }
    if (btn) { btn.disabled = false; btn.textContent = "扫描已装应用"; }
    busy = false;
  }

  function renderIfaces() {
    const sel = $("dom-iface");
    if (sel) {
      const cur = sel.value || "vpn";
      sel.innerHTML = "";
      const g1 = document.createElement("optgroup");
      g1.label = "快捷通道";
      FIXED_CH.forEach((c) => {
        const o = document.createElement("option");
        o.value = c.name; o.textContent = c.label;
        g1.appendChild(o);
      });
      sel.appendChild(g1);
      if (IFACES.length) {
        const g2 = document.createElement("optgroup");
        g2.label = "指定网口";
        IFACES.forEach((i) => {
          const o = document.createElement("option");
          o.value = i.name;
          o.textContent = i.label + " · " + i.name + (i.exit ? "（当前出口）" : "");
          g2.appendChild(o);
        });
        sel.appendChild(g2);
      }
      const exists = Array.prototype.some.call(sel.options, (o) => o.value === cur);
      sel.value = exists ? cur : "vpn";
    }
    const box = $("iface-list");
    if (!box) return;
    if (!IFACES.length) { box.innerHTML = '<span class="hint">正在读取网口…</span>'; return; }
    box.innerHTML = "";
    IFACES.forEach((i) => {
      const c = document.createElement("span");
      c.className = "chip" + (i.exit ? " exit" : "");
      c.textContent = i.name + " · " + i.label + " · " + i.ip + (i.exit ? " · 出口" : "");
      box.appendChild(c);
    });
  }

  async function loadIfaces() {
    try {
      const r = await run(["ifaces"], 20000);
      if (!r.ok) throw new Error(r.error || "读取网口失败");
      IFACES = r.items || [];
      renderIfaces();
      renderRules();
    } catch (e) { /* 网口读不到不影响主功能, 下拉里仍有快捷通道 */ }
  }

  // 一行可填多个域名(逗号/空格分隔)。顺手把粘贴进来的 URL 削成域名
  function normalizeDomains(raw) {
    const parts = String(raw || "").split(/[,\s]+/).filter(Boolean);
    const out = [];
    for (let p of parts) {
      p = p.replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, "").replace(/:\d+$/, "").trim().toLowerCase();
      if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(p)) return "";
      if (out.indexOf(p) < 0) out.push(p);
    }
    return out.join(",");
  }

  async function domSave() {
    const r = await run(["domsave", b64enc($("dom-text").value)], 90000);
    if (!r.ok) throw new Error(r.error || "保存失败");
    const n = Number(r.dom || 0);
    if ($("dom-count")) $("dom-count").textContent = String(n);
    // 生效情况(哪个域名通了/哪个还在等)紧跟着读一次, 规则列表才有 ✓/⚠
    await domStatLoad();
    renderRules();
    await refresh(true);
    return n;
  }

  async function removeRuleLine(idx) {
    if (busy) return;
    const lines = ($("dom-text").value || "").split(/\r?\n/);
    lines.splice(idx, 1);
    $("dom-text").value = lines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
    busy = true;
    try {
      const n = await domSave();
      toast("已删除，剩余生效 " + n + " 条");
    } catch (e) { toast(e.message, true); }
    busy = false;
  }

  async function refresh(force) {
    if (busy && !force) return;
    const had = busy;
    busy = true;
    try {
      const r = await run(["status"]);
      if (!r.ok) throw new Error(r.error || "读取状态失败");
      window.__lastStatus = r;
      render(r); // v3.7: dnsState 已由 status 同步返回, 无需二次异步诊断
    } catch (e) { toast(e.message, true); }
    busy = had;
  }

  async function call(args, okMsg, timeoutMs) {
    if (busy) return false;
    busy = true;
    try {
      // 更新 IP 表要下载数据, 耗时远超普通命令
      const r = await run(args, timeoutMs);
      if (!r.ok) throw new Error(r.error || "操作失败");
      if (args[0] === "log") {
        const lines = r.lines || [];
        $("log").textContent = lines.length ? lines.join("\n") : "（暂无日志）";
        document.querySelector(".logs").open = true;
      } else if (okMsg) toast(okMsg);
      await refresh(true);
      busy = false;
      return true;
    } catch (e) { toast(e.message, true); busy = false; return false; }
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (!trusted()) {
      const n = $("notice");
      n.textContent = "预览模式。请在 KernelSU 管理器 → 模块里打开本页操作。";
      n.classList.remove("hidden");
      document.querySelectorAll("button").forEach((b) => { b.disabled = true; });
      return;
    }
    $("btn-refresh").addEventListener("click", () => { refresh(); checkLoad(); vmLoad(); });
    $("btn-check") && $("btn-check").addEventListener("click", () => checkLoad());
    // v3.1 内核VPN模式切换: 写完配置守护 2 秒内自动生效
    $("vpn-mode-select") && $("vpn-mode-select").addEventListener("change", (e) => {
      const v = e.target.value;
      const label = (vmItems.find((x) => x.value === v) || {}).label || v;
      call(["vpnmode", v], "已切换内核VPN模式：" + label).then((okd) => {
        if (!okd) vmLoad();
        setTimeout(() => { checkLoad(true); }, 3000); // 3秒后体检确认生效
      });
    });
    $("usbtether-toggle").addEventListener("click", () => {
      const on = !$("usbtether-toggle").classList.contains("on");
      // 先动 UI 再发命令: 命令要 root 往返, 不先给反馈会让人以为"点了没反应"
      $("usbtether-toggle").classList.toggle("on", on);
      call(["usbtether", on ? "1" : "0"],
        on ? "已接管 USB 网络共享（插拔数据线不再重建规则）" : "已关闭 USB 网络共享接管");
    });
    $("share-toggle").addEventListener("click", () => {
      const on = !$("share-toggle").classList.contains("on");
      // 先动 UI 再发命令: 命令要 root 往返, 不先给反馈会让人以为"点了没反应"
      $("share-toggle").classList.toggle("on", on);
      call(["share", on ? "1" : "0"], on ? "已开启热点共享" : "已关闭热点共享（本机不受影响）");
    });
    $("smart-toggle").addEventListener("click", () => {
      const on = !$("smart-toggle").classList.contains("on");
      $("smart-toggle").classList.toggle("on", on);
      call(["profile", on ? "smart" : "global"], on ? "已开启智能分流" : "已切到全部走VPN").then(() => {
        // 开启智能分流要重建 6000+ 条路由(约1分钟), 过一会儿再刷一次看进度
        if (on) setTimeout(() => refresh(true), 10000);
      });
    });
    $("dns-toggle").addEventListener("click", () => {
      const on = !$("dns-toggle").classList.contains("on");
      $("dns-toggle").classList.toggle("on", on);
      // 打开时要逐个验证上游是否可用, 比普通命令慢
      call(["dnsfix", on ? "1" : "0"], on ? "DNS 防污染已开启" : "DNS 防污染已关闭", 45000);
    });
    $("btn-update").addEventListener("click", () => {
      if (!window.confirm("从 GitHub 下载最新的国内 IPv4/IPv6 表？\n大约 30-60 秒，会经过 VPN 下载。")) return;
      $("upd-hint").textContent = "正在从 GitHub 下载…";
      call(["update"], "IP 表已更新", 120000).then((okd) => {
        if (!okd) { $("upd-hint").textContent = "更新失败，稍后再试"; return; }
        // 新表落盘后要重建 6000+ 条路由(约1分钟), 期间"已生效"会从 0 慢慢涨回来
        $("upd-hint").textContent = "已更新，正在重建分流表（约1分钟）…";
        [15, 45, 80].forEach((t) => setTimeout(() => refresh(true), t * 1000));
      });
    });
    // NetProxy 开关: 打开=拉起核心(没有 TUN 会自动切), 关掉=停核心
    $("np-toggle") && $("np-toggle").addEventListener("click", () => {
      if (busy) return;
      const btn = $("np-toggle");
      const on = !btn.classList.contains("on");
      btn.classList.toggle("on", on);
      $("np-desc").textContent = on ? "正在启动核心，第一次可能要几十秒…" : "正在停止…";
      // 启动要拉起 sing-box + 可能重下规则集, 比普通命令慢得多
      call(["np", on ? "on" : "off"], on ? "NetProxy 已开启" : "NetProxy 已关闭", 180000)
        .then((okd) => { if (!okd) refresh(true); });
    });
    $("btn-log").addEventListener("click", () => call(["log"]));
    $("btn-restart").addEventListener("click", () => call(["restart"], "守护已重启"));
    // 一键修复: 清污染缓存 + 对齐系统 DNS + 重建域名路由 + 必要时拉起核心 —— 全在手机上完成
    const doHeal = async () => {
      if (busy) return;
      // v3.7: 先做权威诊断, 区分"无科学网络"和"被污染"
      await dnsDiagLoad();
      if (window.__dnsDiag && window.__dnsDiag.state === "no_network") {
        toast("当前无科学网络：请先打开 VPN（Tailscale/NetProxy/V2Ray）或检查软路由。DNS 修复解决不了外网不通。", true);
        const sub = $("heal-sub");
        if (sub) sub.textContent = "当前无科学网络 —— 请先打开 VPN，这不是 DNS 污染问题";
        return;
      }
      const bar = $("btn-heal-top");
      busy = true;
      if (bar) { bar.disabled = true; bar.classList.remove("ok", "err"); bar.classList.add("busy"); }
      if ($("heal-go")) $("heal-go").textContent = "修复中…";
      if ($("heal-sub")) $("heal-sub").textContent = "正在对齐系统 DNS、清掉被污染的解析缓存…（最多 1 分钟）";
      try {
        const r = await run(["heal"], 150000);
        if (!r.ok) throw new Error(r.error || "修复失败");
        const clean = r.heal === "ok";
        if (bar) bar.classList.add(clean ? "ok" : "err");
        if ($("heal-go")) $("heal-go").textContent = clean ? "再修一次" : "重试";
        if ($("heal-sub")) {
          $("heal-sub").textContent = clean
            ? "已修复：解析正常（" + (r.ytIP || "ok") + "），域名定向的路由也重建了一遍"
            : "缓存已清，但解析仍异常（" + (r.ytIP || "无解析") + "）——请确认 VPN 连着、出口节点在线，然后再点一次";
        }
        toast(clean ? "已修复，解析正常（" + (r.ytIP || "ok") + "）"
          : "已清理，但解析仍异常（" + (r.ytIP || "无解析") + "）：请确认 VPN 连着、出口节点在线", !clean);
        await refresh(true);
        await checkLoad(true); // v3.0 修复后立刻重新体检
        await domStatLoad();
        renderRules();
      } catch (e) {
        if (bar) bar.classList.add("err");
        if ($("heal-go")) $("heal-go").textContent = "重试";
        if ($("heal-sub")) $("heal-sub").textContent = e.message;
        toast(e.message, true);
      }
      if (bar) bar.disabled = false;
      busy = false;
    };
    $("btn-heal-top") && $("btn-heal-top").addEventListener("click", doHeal);
    $("btn-reset").addEventListener("click", () => {
      if (window.confirm("恢复默认设置？")) call(["reset"], "已恢复默认");
    });
    // v3.4 流量定向模拟: 开关 / 保存 / 重新读取
    // 域名定向: 批量保存 / 重新读取配置文件 / 快速添加(填域名+选网口, 立即生效)
    $("btn-domreload") && $("btn-domreload").addEventListener("click", domLoad);
    $("btn-domsave") && $("btn-domsave").addEventListener("click", async () => {
      const btn = $("btn-domsave");
      if (busy) return;
      busy = true; btn.disabled = true;
      const old = btn.textContent;
      btn.textContent = "应用中…";
      try {
        const n = await domSave();
        toast("已应用，生效 " + n + " 条" + (n === 0 ? "（域名解析不出来？检查网络后再试）" : ""));
      } catch (e) { toast(e.message, true); }
      btn.textContent = old; btn.disabled = false; busy = false;
    });
    // ---- 「填进去就生效」: 不用点按钮 ----
    // 支持三种粘贴内容:
    //   1) 纯域名:            chatgpt.com
    //   2) 多个域名:          a.com,b.com
    //   3) 整段规则(多行):    a.com=vpn / b.com,wlan0 ...
    // 通道没写就用下拉里当前选的那个。
    async function importRules(text) {
      if (busy) return 0;
      const cur = ($("dom-iface") && $("dom-iface").value) || "vpn";
      const lines = ($("dom-text").value || "").split(/\r?\n/);
      let added = 0, bad = 0;
      String(text || "").split(/\r?\n/).forEach((ln) => {
        let s = ln.trim();
        if (!s || s.charAt(0) === "#") return;
        let ch = cur, domsRaw = s;
        const i = s.indexOf("=");
        if (i > 0) { domsRaw = s.slice(0, i); ch = s.slice(i + 1).trim() || cur; }
        const doms = normalizeDomains(domsRaw);
        if (!doms) { bad++; return; }
        // 同一出口已有那一行 → 合并进去(自动去重), 不另起一行
        let merged = false;
        for (let k = 0; k < lines.length; k++) {
          const t = lines[k].trim();
          const j = t.indexOf("=");
          if (j < 1) continue;
          if (t.slice(j + 1).trim() !== ch) continue;
          const have = t.slice(0, j).split(",").map((x) => x.trim()).filter(Boolean);
          const put = doms.split(",").filter((d) => have.indexOf(d) < 0);
          lines[k] = have.concat(put).join(",") + "=" + ch;
          merged = true;
          break;
        }
        if (!merged) lines.push(doms + "=" + ch);
        added++;
      });
      if (!added) { toast(bad ? "没识别到合法域名（例如 chatgpt.com）" : "没有内容", true); return 0; }
      $("dom-text").value = lines.join("\n").replace(/^\n+|\n+$/g, "");
      busy = true;
      try {
        const n = await domSave();
        if ($("dom-input")) $("dom-input").value = "";
        toast("已生效 " + n + " 条" + (n === 0 ? "（域名还没解析出来？模块会在后台自动重试）" : "（点列表后的 × 可删除）"));
        return n;
      } catch (e) { toast(e.message, true); return 0; }
      finally { busy = false; }
    }

    let autoTimer = null;
    const autoAdd = (delay) => {
      const inp = $("dom-input");
      if (!inp || !inp.value.trim()) return;
      if (autoTimer) clearTimeout(autoTimer);
      autoTimer = setTimeout(() => {
        autoTimer = null;
        if ($("dom-input") && $("dom-input").value.trim()) importRules($("dom-input").value);
      }, delay || 280);
    };

    $("btn-domadd") && $("btn-domadd").addEventListener("click", () => {
      if (autoTimer) { clearTimeout(autoTimer); autoTimer = null; }
      importRules($("dom-input") ? $("dom-input").value : "");
    });
    // 输完离开输入框、或从别处粘贴 → 自动生效(这就是"填进去就行")
    $("dom-input") && $("dom-input").addEventListener("blur", () => autoAdd(300));
    $("dom-input") && $("dom-input").addEventListener("paste", (e) => {
      const cd = e.clipboardData || window.clipboardData;
      const t = cd ? cd.getData("text") : "";
      // 含 = 或换行说明是整段规则, 自己接管(否则按普通文本落到输入框再自动生效)
      if (!/[=\n]/.test(t)) { autoAdd(500); return; }
      e.preventDefault();
      importRules(t);
    });
    $("dom-input") && $("dom-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); $("btn-domadd") && $("btn-domadd").click(); }
    });

    // ---- 应用直连 ----
    $("btn-appscan") && $("btn-appscan").addEventListener("click", appScan);
    $("app-search") && $("app-search").addEventListener("input", renderAppList);
    const appAdd = () => {
      const v = (($("app-input") && $("app-input").value) || "").trim();
      if (!/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/.test(v)) {
        toast("包名格式不对，例如 com.taobao.idlefish", true);
        return;
      }
      if (APP_ON.indexOf(v) >= 0) { toast("已经在列表里了"); return; }
      APP_ON.push(v);
      if ($("app-input")) $("app-input").value = "";
      busy = true;
      appSave().then((n) => toast("已生效，" + n + " 个应用走直连"))
        .catch((e) => toast(e.message, true))
        .finally(() => { busy = false; });
    };
    $("btn-appadd") && $("btn-appadd").addEventListener("click", appAdd);
    $("app-input") && $("app-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); appAdd(); }
    });

    // v4.2: 串行执行, 避免 ksu.spawn 并发冲突(status先发成功后, 并发的check被吞→一直检测中)
    (async () => {
      try { await refresh(); } catch (e) {}
      try { await checkLoad(true); } catch (e) {}
      try { await vmLoad(); } catch (e) {}
      try { await loadIfaces(); } catch (e) {}
    })();
    if ($("app-preset")) appLoad();
    // 后台每 15 秒把"哪个域名通了 / 哪个还在自动重试"刷新一次, 不用手动刷页面
    let appTick = 0;
    setInterval(() => {
      if (busy || document.hidden) return;
      if ($("dom-text") && $("dom-text").value.trim()) domStatLoad().then(renderRules);
      if (++appTick % 2 === 0 && $("app-preset")) appLoad();
      if (appTick % 2 === 0) checkLoad(true); // v3.0 每30秒自动体检一次
    }, 15000);
    // 首次打开时把当前配置读进编辑框(只在空的时候读, 免得覆盖正在编辑的内容)
    if ($("dom-text") && !$("dom-text").value) domLoad();
    else renderRules();
  });
})();
