(() => {
  "use strict";
  const ctlPath = "/data/adb/modules/phone-dns-manager/bin/pdm-ctl";
  const $ = (id) => document.getElementById(id);
  let apps = [];
  let selected = [];
  let sequence = 0;
  let currentStatus;
  let toastTimer;
  let activeTab = "status";
  let checkingSince = 0, statusRequest = 0, switching = false;

  const quote = (value) => "'" + String(value).replace(/'/g, "'\\''") + "'";
  const title = (name) => (window.APP_NAMES || {})[name] || name;
  const setText = (id, value) => { $(id).textContent = value; };

  function toast(message) {
    setText("toast", message);
    $("toast").classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => $("toast").classList.add("hidden"), 3300);
  }

  function ctl(command, ...args) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu?.exec !== "function") return reject(new Error("请从 KernelSU 模块管理器打开"));
      const callback = "_pdm_callback_" + ++sequence;
      const timer = setTimeout(() => {
        delete window[callback];
        reject(new Error("读取超时，请重试"));
      }, 45000);
      window[callback] = (code, stdout, stderr) => {
        clearTimeout(timer);
        delete window[callback];
        if (code === 0) resolve((stdout || "").trim());
        else reject(new Error((stderr || stdout || "操作失败").trim()));
      };
      try {
        window.ksu.exec([ctlPath, command, ...args.map(quote)].join(" "), "{}", callback);
      } catch (error) {
        clearTimeout(timer);
        delete window[callback];
        reject(error);
      }
    });
  }

  async function read(command, ...args) {
    return JSON.parse(await ctl(command, ...args));
  }

  function make(tag, value, css) {
    const element = document.createElement(tag);
    if (value !== undefined) element.textContent = value;
    if (css) element.className = css;
    return element;
  }

  async function action(control, run, onError) {
    control.disabled = true;
    try {
      await run();
    } catch (error) {
      if (onError) onError();
      toast(error.message);
    } finally {
      control.disabled = control.id === "markHome" && (!currentStatus?.wifi_bssid || !!currentStatus?.is_home_wifi);
    }
  }

  const stateLabels = { P0: "已关闭", P1: "家庭 Wi‑Fi", P2: "手机 VPN", P3: "原生网络" };
  const dnsLabels = {
    system: "系统 DNS", system_failopen: "已回退系统 DNS", system_private_dns: "系统私人 DNS",
    router_native: "由家庭路由器处理", vpn_native: "由 VPN 处理",
  };

  async function loadStatus() {
    const request = ++statusRequest;
    const s = await read("status");
    if (request !== statusRequest) return s;
    currentStatus = s;
    $("homeDns").checked = !!s.home_dns;
    setText("activeDns", s.dns_nat_active && s.chinadns_alive ? s.upstream || "待确认" : "未接管");
    $("homePin").checked = !!s.home_pin;
    setText("homeState", (s.home_pin ? ({inactive:"当前节点按普通网络使用",tunnel:"已配置家庭隧道", blocked:"通道不可用，已限制 UU", unsupported:"保护能力不足"}[s.home_state] || "尚未确认") : "未启用") + " · 公网出口未知");
    if (!vpnGwDirty && document.activeElement !== $("vpnGw")) $("vpnGw").value = s.vpn_gw || "";
    if (!dnsGwDirty && document.activeElement !== $("dnsVpnGw")) $("dnsVpnGw").value = s.vpn_gw || "";
    $("kernelVpn").checked = s.kernel_vpn_intent !== "off";
    $("vpnCutSw").checked = s.vpn_cut_switch !== "off";
    $("markHome").disabled = !s.wifi_bssid;
    setText("markHome", s.vpn_gw ? "更新 WiFi VPN 标记" : "保存 WiFi VPN 标记");
    setText("sim", s.sim_slot === "unknown" ? "未知" : "卡 " + s.sim_slot + " · " + (s.mccmnc || "未知") + (s.roaming === "true" ? " · 漫游" : ""));
    $("masterToggle").checked = Boolean(s.enabled);
    $("masterToggle").disabled = switching;
    setText("version", s.version || "KernelSU");
    const actualState = s.enabled && s.state === "P0" ? "" : s.state;
    $("stateBadge").classList.toggle("off", !s.enabled || s.state === "P3");
    setText("stateBadge", stateLabels[actualState] || "正在检测");
    setText("stateLabel", actualState ? s.state_label || stateLabels[actualState] : "正在识别手机网络");
    setText("stateReason", actualState ? s.reason : "等待事件主脑报告状态");
    setText("updatedAt", actualState && s.updated_at ? "更新 " + s.updated_at : "");
    setText("valUplink", s.uplink_type === "wifi" ? s.wifi_ssid || "Wi‑Fi" :
      s.uplink_type === "cell" ? "蜂窝网络" : s.uplink_dev || "无连接");
    const coreNames = { shellscaled: "Shellscaled", magic_v2ray: "Magic V2Ray" };
    setText("valVpn", s.vpn_active ? coreNames[s.vpn_core] || s.vpn_core : s.ts_active ? "仅 Tailscale 内网" : "未检测到出口");
    setText("valDns", ["chinadns", "doh"].includes(s.dns_mode) ? s.chinadns_alive && s.dns_nat_active ? (s.dns_mode === "doh" ? "域名分流 · 备用引擎" : "域名分流 · 主引擎") : "接管异常" :
      dnsLabels[s.dns_mode] || "检测中");
    setText("valIpv6", s.v6_block_active ? s.ipv6_mode === "vpn_only" ? "仅 VPN 出口放行" : "已拦截公网 IPv6" :
      ["reject_wan", "vpn_only"].includes(s.ipv6_mode) ? "规则未生效" : "由系统处理");
    setText("valLoop", s.monitor_alive ? "等待网络事件" : !s.enabled ? "已停止" : "监听未就绪");
    setText("valSmart", s.smart_active ? "已启用" : "未启用");
    setText("valRules", s.home_state === "tunnel" ? "UU 家庭通道 · " + s.uid_rule_count + " 条直连" : s.uid_rule_count ? s.uid_rule_count + " 条 UID 规则已生效" : s.state === "P2" ? "无生效规则" : "待命");
    const warnings = [];
    setText("capability", s.settings_observer ? "监听链路、地址、路由和系统设置文件变更。独立换卡通知取决于系统写入，远端节点状态未知。" : "仅使用内核网络事件。无独立换卡通知时请手动重新应用，远端节点状态未知。");
    if (s.transition) warnings.push("策略正在变更，当前为读取时的快照，请稍后手动刷新。");
    if (s.ambiguous) warnings.push("同名 Wi-Fi 未匹配已保存的接入点，请核实后标记。");
    if (s.enabled && !s.monitor_alive) warnings.push("内核事件监听未就绪，无法自动切换。");
    const checking = s.enabled && (!actualState || s.dns_mode === "checking");
    if (checking) {
      checkingSince ||= Date.now();
      const elapsed = Math.floor((Date.now() - checkingSince) / 1000);
      setText("stateBadge", "启动中");
      setText("stateLabel", actualState ? "正在检查 DNS 上游" : "正在识别手机网络");
      setText("stateReason", "检测通过后自动接管，期间沿用原有 DNS。可随时关闭。");
      setText("valDns", "检测中 · " + elapsed + " 秒");
      setText("stateReason", "检查结束后请点击刷新状态。");
    } else checkingSince = 0;
    if (s.enabled && s.state === "P2" && s.dns_mode === "system_failopen") warnings.push("DNS 上游或规则检查未通过，已保留系统 DNS。");
    if (s.enabled && s.warn_double_vpn) warnings.push("家庭 Wi‑Fi 和手机 VPN 同时运行。");
    if (s.enabled && !s.has_chinadns_bin) warnings.push("安装包缺少 DNS 解析器。");
    setText("warnBox", warnings.join("\n"));
    $("warnBox").classList.toggle("hidden", !warnings.length);
    $("btnReapply").disabled = !s.enabled || checking;
    return s;
  }

  async function loadWifi() {
    const [s, networks] = await Promise.all([read("status"), read("wifi-list")]);
    setText("currentWifi", s.wifi_ssid || "未连接 Wi‑Fi");
    setText("wifiMatch", s.is_home_wifi ? "家庭网络" : "未标记");
    $("wifiMatch").classList.toggle("hidden", !s.wifi_ssid);
    const list = $("wifiList");
    list.replaceChildren();
    if (!networks.length) list.append(make("p", "尚未标记家庭网络", "muted"));
    for (const network of networks) {
      const row = make("div", undefined, "item");
      const meta = make("div", undefined, "meta");
      meta.append(make("strong", network.ssid, "title"), make("span", (network.bssid || "旧标记") + " · IPv6 " + ({yes:"支持",no:"不支持"}[network.v6] || "未确认"), "sub"));
      if (network.bssid) {
        const mode = make("select");
        mode.setAttribute("aria-label", network.ssid + " 路由器 VPN 的 IPv6 支持状态");
        for (const [v,t] of [["unknown","IPv6 未确认"],["yes","支持 IPv6"],["no","不支持 IPv6"]]) mode.append(new Option(t,v));
        mode.value = network.v6 || "unknown";
        mode.addEventListener("change", () => action(mode, async () => {
          await ctl("wifi-v6",network.ssid,network.bssid,mode.value);
          await loadWifi();
        }, () => { mode.value = network.v6 || "unknown"; }));
        meta.append(mode);
      }
      const remove = make("button", "移除", "btn danger");
      remove.addEventListener("click", () => action(remove, async () => {
        await ctl("wifi-del", network.ssid, network.bssid || "");
        await loadWifi();
        toast("已移除家庭标记");
      }));
      row.append(meta, remove);
      list.append(row);
    }
  }

  function renderApps() {
    const query = $("appSearch").value.trim().toLowerCase();
    const list = $("appList");
    list.replaceChildren();
    const byPackage = new Map(selected.map((item) => [item.package, item]));
    const filtered = apps.filter((name) => [name, title(name)].some((text) => text.toLowerCase().includes(query)));
    if (!filtered.length) list.append(make("p", query ? "未找到匹配的应用" : "没有读取到第三方应用", "muted"));
    const entries = document.createDocumentFragment();
    for (const name of filtered) {
      const item = byPackage.get(name);
      const row = make("label", undefined, "item");
      const info = make("div", undefined, "meta");
      const detail = item && item.active_uids ? item.active_uids + " 条 UID 规则生效" : name;
      info.append(make("strong", title(name), "title"), make("span", detail, "sub"));
      const box = make("input");
      box.type = "checkbox";
      box.checked = Boolean(item);
      box.addEventListener("change", () => action(box, async () => {
        await ctl("vpn-app", name, box.checked ? "1" : "0");
        await loadApps(false);
        toast("分流名单已更新");
      }, () => { box.checked = !box.checked; }));
      row.append(info, box);
      entries.append(row);
    }
    list.append(entries);
  }

  async function loadApps(reload = false) {
    await loadStatus();
    const calls = [read("cfg-get"), read("apps-state")];
    if (reload || !apps.length) calls.push(read("apps-installed"));
    const [config, statesRaw, installed] = await Promise.all(calls);
    if (installed) apps = installed;
    const bundle = Array.isArray(statesRaw) ? { apps: statesRaw } : (statesRaw || {});
    const all = Array.isArray(bundle.apps) ? bundle.apps : [];
    selected = all.filter(item => item.vpn).map(item => ({
      package: item.package,
      active_uids: item.active_uids ?? 1,
      mode: item.mode || "vpn"
    }));
    if (bundle.title) setText("appsTitle", bundle.title);
    const old = $("policyPkg").value;
    $("policyPkg").replaceChildren(...selected.map(item => new Option(title(item.package), item.package)));
    if (selected.some(item => item.package === old)) $("policyPkg").value = old;
    showMode();
    $("modeSave").disabled = $("checkRoute").disabled = !selected.length;
    if (reload || !$("routes").dataset.loaded) { $("routes").value = await ctl("routes-get"); $("routes").dataset.loaded = "1"; }
    const counts = selected.reduce((count, item) => count + item.active_uids, 0);
    setText("appsState", selected.length ? selected.length + " 个已选 · " + counts + " 条 UID 规则生效" : "尚未选择应用");
    $("selectedApps").replaceChildren();
    for (const item of selected) {
      const chip = make("button", title(item.package) + " ×", "chip");
      chip.setAttribute("aria-label", "移除 " + title(item.package));
      chip.addEventListener("click", () => action(chip, async () => {
        await ctl("vpn-app", item.package, "0");
        await loadApps(false);
      }));
      $("selectedApps").append(chip);
    }
    renderApps();
  }

  async function loadConfig() {
    const [config, domains] = await Promise.all([read("cfg-get"), ctl("domains-get")]);
    $("cfgChinaDns").value = config.china_dns;
    $("cfgTrustDns").value = config.trust_dns;
    $("cfgVpnIpv6").checked = Boolean(config.vpn_has_ipv6);
    $("cfgMagicDns").checked = Boolean(config.magic_v2ray_dns_takeover);
    $("cfgDohFallback").checked = Boolean(config.dns_doh_fallback);
    $("customDomains").value = domains;
  }

  const loaders = { status: loadStatus, wifi: loadWifi, apps: loadApps, dns: loadConfig,
    logs: async () => setText("logOut", await ctl("logs", "100")) };

  document.querySelectorAll(".tab").forEach((button) => button.addEventListener("click", () => {
    activeTab = button.dataset.tab;
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "tab-" + activeTab);
    });
    document.querySelectorAll(".tab").forEach((tab) => {
      tab.classList.toggle("active", tab === button);
      if (tab === button) tab.setAttribute("aria-current", "page"); else tab.removeAttribute("aria-current");
    });
    window.scrollTo(0, 0);
    loaders[activeTab]().catch((error) => toast(error.message));
  }));

  function bind(id, callback) {
    $(id).addEventListener("click", () => action($(id), callback));
  }

  $("masterToggle").addEventListener("change", () => action($("masterToggle"), async () => {
    const on = $("masterToggle").checked;
    ++statusRequest;
    switching = true;
    checkingSince = on ? Date.now() : 0;
    setText("stateBadge", on ? "启动中" : "关闭中");
    setText("stateLabel", on ? "正在启动网络监听" : "正在清理模块规则");
    setText("stateReason", on ? "请稍后刷新状态" : "即将交还系统网络");
    toast(on ? "正在开启 DNS 管家…" : "正在关闭 DNS 管家…");
    try {
      await ctl("power", on ? "on" : "off");
    } finally {
      switching = false;
    }
    await loadStatus();
    toast(on ? "已开启，请手动刷新" : "已关闭，已交还系统网络");
    if (activeTab !== "status") await loaders[activeTab]();
  }, () => {
    $("masterToggle").checked = Boolean(currentStatus?.enabled);
    loadStatus().catch(() => setText("stateLabel", "请刷新状态"));
  }));
  bind("btnRefresh", loadStatus);
  bind("btnReapply", async () => { await ctl("apply"); await loadStatus(); toast("已提交，请稍后手动刷新"); });
  bind("btnLoadApps", () => loadApps(true));
  bind("btnAutoVpn", async () => { await ctl("vpn-apps-auto"); await loadApps(true); toast("已识别国外软件并标记走 VPN"); });
  $("appSearch").addEventListener("input", renderApps);
  function showMode() {
    $("appMode").value = selected.find(item => item.package === $("policyPkg").value)?.mode || "auto";
    setText("checkResult", "公网出口未知");
  }
  $("policyPkg").addEventListener("change", showMode);
  bind("modeSave", async () => {
    await ctl("app-mode", $("policyPkg").value, $("appMode").value);
    await loadApps(false); toast("已保存配置，请核对实际路径");
  });
  bind("checkRoute", async () => {
    setText("checkResult", "查询中");
    try { setText("checkResult", await ctl("route-check", $("policyPkg").value, $("checkIp").value.trim())); }
    catch(e) { setText("checkResult", e.message); }
  });
  $("homeDns").addEventListener("change", () => action($("homeDns"), async () => {
    await ctl("home-dns", Number($("homeDns").checked)); toast("家庭 DNS 设置已保存");
  }, () => loadStatus()));
  $("homePin").addEventListener("change", () => action($("homePin"), async () => {
    await ctl("home-pin", Number($("homePin").checked));
    setText("homeState", "已保存，请刷新状态核实。公网出口未知");
  }, () => loadStatus()));
  bind("saveRoutes", async () => { await ctl("routes-set", $("routes").value); toast("已保存，需选中对应应用才会应用"); });
  bind("undoRoutes", async () => { await ctl("routes-restore"); $("routes").value = await ctl("routes-get"); toast("已恢复"); });
  let vpnGwDirty = false, dnsGwDirty = false;
  $("vpnGw").addEventListener("input", () => { vpnGwDirty = true; });
  $("dnsVpnGw").addEventListener("input", () => { dnsGwDirty = true; });
  bind("markHome", async () => {
    const gw = $("vpnGw").value.trim();
    const st = JSON.parse(await ctl("status"));
    if (!st.wifi_ssid || !st.wifi_bssid) { toast("未连接 Wi-Fi"); return; }
    await ctl("wifi-vpn", st.wifi_ssid, st.wifi_bssid, gw || "-");
    vpnGwDirty = false;
    toast(gw ? "已标记：名单软件走 " + gw : "已清除 WiFi VPN 标记");
    await loadStatus();
  });
  bind("btnDnsVpnGw", async () => {
    const gw = $("dnsVpnGw").value.trim();
    const st = JSON.parse(await ctl("status"));
    if (!st.wifi_ssid || !st.wifi_bssid) { toast("未连接 Wi-Fi"); return; }
    await ctl("wifi-vpn", st.wifi_ssid, st.wifi_bssid, gw || "-");
    dnsGwDirty = false;
    toast(gw ? "已标记：名单软件走 " + gw : "已清除 WiFi VPN 标记");
    await loadStatus();
  });
  bind("perf", async () => setText("logOut", await ctl("performance")));
  $("kernelVpn").addEventListener("change", () => action($("kernelVpn"), async () => {
  $("vpnCutSw").addEventListener("change", () => action($("vpnCutSw"), async () => {
    const on = $("vpnCutSw").checked;
    await ctl("vpn-cut", on ? "on" : "off");
    toast(on ? "带 VPN WiFi 自动掐断已开启" : "带 VPN WiFi 自动掐断已关闭");
    await loadStatus();
  }, () => loadStatus()));
    const on = $("kernelVpn").checked;
    await ctl("kernel-vpn", on ? "on" : "off");
    toast(on ? "内核 VPN 常开已开启" : "内核 VPN 已手动关闭");
    await loadStatus();
  }, () => loadStatus()));
  bind("backup", async () => setText("logOut", "本机备份已保存\n" + await ctl("backup")));
  bind("restore", async () => {
    if (!window.confirm("从最近一次本机备份恢复 DNS、应用和网络配置？")) return;
    await ctl("restore"); $("routes").dataset.loaded = ""; apps = [];
    await loadStatus(); toast("配置已恢复，总开关保持关闭");
  });
  bind("filterLogs", async () => {
    const q=$("logQuery").value.trim();
    setText("logOut",(await ctl("logs")).split("\n").filter(line=>line.includes(q)).join("\n") || "没有匹配记录");
  });
  bind("clearLog", async () => { await ctl("logs-clear"); await loaders.logs(); });
  bind("btnSaveCfg", async () => {
    await ctl("cfg-save", $("cfgChinaDns").value, $("cfgTrustDns").value,
      Number($("cfgVpnIpv6").checked), Number($("cfgMagicDns").checked), Number($("cfgDohFallback").checked));
    await loadStatus();
    toast("已保存 DNS 设置");
  });
  bind("btnSaveDomains", async () => {
    await ctl("domains-set", $("customDomains").value);
    toast("已保存域名");
  });
  bind("btnLoadLogs", loaders.logs);
  bind("btnLoadDiag", async () => setText("logOut", await ctl("diag")));
  loadStatus().catch((error) => { setText("stateLabel", "无法读取模块状态"); setText("stateReason", error.message); });
})();
