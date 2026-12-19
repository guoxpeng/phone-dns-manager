(() => {
  "use strict";
  // DNS 管家 V3.2 WebUI —— 只通过 pdm-cli 读写；客户端绝不碰路由/规则/VPN。
  // @PDM_CLI_PATH@ 由 build-module.sh 按下发的模块 ID 生成绝对路径。
  const DEFAULT_CTL = "@PDM_CLI_PATH@";
  const CTL = (typeof window !== "undefined" && window.PDM_CLI_PATH) || DEFAULT_CTL;
  const $ = (id) => document.getElementById(id);
  const STATE_LABEL = { off: "已关闭", bypass: "直通", on: "保护中" };
  const PHASE_LABEL = { None: "未切断", Cut: "已切断", RestorePending: "待恢复" };
  const VPN_LABEL = { CutByModule: "已自动切断", Running: "运行中", Unknown: "未运行/未知" };

  let toastTimer = null;
  let cmdSeq = 0;
  let status = null;
  let statusSeq = 0;
  let apps = [];             // [{package, user, name, desired, origDesired, status}]
  let appsRev = null;        // 应用页配置版本
  let appsGen = 0;
  let savingApps = false;
  let pendingAutoSave = false;
  let cfgRev = null;         // 设置页配置版本
  let lastWifiCur = null;    // 设置页当前已连 WiFi
  let wifiRecords = [];      // 已添加的科学 WiFi 列表
  let editingWifiIdx = -1;   // 正在行内修改的索引

  function validV4(ip) {
    const ps = String(ip || "").split(".");
    if (ps.length !== 4) return false;
    return ps.every(p => /^\d{1,3}$/.test(p) && !(p.length > 1 && p[0] === "0") && Number(p) <= 255);
  }

  function name(pkg) { return (window.APP_NAMES || {})[pkg] || pkg; }
  function txt(id, v) { const el = $(id); if (el) el.textContent = v; }
  function quote(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
  function userLabel(u) { return u === 0 ? "用户 0" : ("用户 " + u + (u === 10 ? "（分身）" : "")); }

  function syncRev(res, target) {
    if (!res || typeof res !== "object") return;
    const nextRev = Number.isInteger(res.desiredRevision) ? res.desiredRevision
      : (res.code === "stale_revision" && Number.isInteger(res.currentRev) ? res.currentRev : null);
    if (nextRev === null) return;
    if (target === "apps" || target === "all") appsRev = nextRev;
    if (target === "cfg" || target === "all") cfgRev = nextRev;
    if (status && typeof status === "object") status.configRev = nextRev;
  }

  function toast(msg) {
    const t = $("toast");
    if (!t) return;
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 2800);
  }

  function cli(...parts) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu?.exec !== "function") {
        return reject(new Error("请从 KernelSU 管理器的模块页面打开"));
      }
      const my = ++cmdSeq;
      const cmd = [CTL].concat(parts.map(quote)).join(" ");
      const cb = "_pdm_cb_" + my;
      const timer = setTimeout(() => {
        delete window[cb];
        reject(new Error("命令超时；请稍后刷新查看状态，不要重复提交"));
      }, 20000);
      window[cb] = (code, out, err) => {
        clearTimeout(timer);
        delete window[cb];
        const raw = String(out || "").trim();
        if (!raw) {
          const emsg = String(err || "").trim();
          return reject(new Error(emsg || ("命令失败(code=" + code + ")")));
        }
        const last = raw.split("\n").filter(Boolean).pop();
        try {
          const obj = JSON.parse(last);
          if (!obj || typeof obj !== "object") return reject(new Error("响应格式异常"));
          resolve(obj);
        } catch (_) {
          reject(new Error("响应不是合法 JSON: " + raw.slice(0, 120)));
        }
      };
      try {
        window.ksu.exec(cmd, "{}", cb);
      } catch (e) {
        clearTimeout(timer);
        delete window[cb];
        reject(e);
      }
    });
  }

  async function read(...parts) {
    const res = await cli(...parts);
    if (res.ok !== true) {
      const msg = res.error || res.code || "请求失败";
      const err = new Error(msg);
      err.code = res.code || "error";
      throw err;
    }
    return res;
  }

  async function readSoft(...parts) {
    try {
      const res = await cli(...parts);
      return res && typeof res === "object" ? res : { ok: false, code: "bad_response", error: "响应格式异常" };
    } catch (e) {
      return { ok: false, code: "cli_error", error: e.message };
    }
  }

  async function act(btn, fn, restore = true) {
    const was = btn.disabled;
    btn.disabled = true;
    try { await fn(); }
    catch (e) { toast(e.message); }
    finally { if (restore) btn.disabled = was; }
  }

  // ---------- 状态页 ----------
  function renderStatus(s) {
    status = s;
    const mode = (s.mode === "off" || s.mode === "bypass" || s.mode === "on") ? s.mode : "unknown";
    const enabled = s.enabled === true;
    const latest = s.latest === true;
    const applied = s.applied === true;
    const capsMissing = s.capabilitiesMissing !== false;
    const protectedNow = mode === "on" && enabled && latest && applied && !capsMissing;

    txt("version", typeof s.version === "string" ? s.version : "—");
    $("masterToggle").checked = enabled;
    $("masterToggle").disabled = false;
    txt("masterLabel", mode === "unknown" ? "未知" : (STATE_LABEL[mode] || "未知"));

    let bLabel, bCls;
    if (mode === "unknown") { bLabel = "未知"; bCls = "unknown"; }
    else if (mode === "off" || !enabled) { bLabel = "已关闭"; bCls = "off"; }
    else if (!latest) { bLabel = "等待确认"; bCls = "unknown"; }
    else if (mode === "bypass") { bLabel = "直通（不接管）"; bCls = "unknown"; }
    else if (protectedNow) { bLabel = "保护中"; bCls = "on"; }
    else { bLabel = "期望保护（未生效）"; bCls = "unknown"; }
    const badge = $("stateBadge");
    badge.textContent = bLabel;
    badge.className = "badge " + bCls;
    txt("stateLabel", bLabel);
    txt("stateReason", typeof s.note === "string" ? s.note : "");
    txt("updatedAt", "");
    txt("modeChip", "模式 " + (mode === "unknown" ? "未知" : STATE_LABEL[mode]));
    txt("confChip", "配置 rev " + (Number.isInteger(s.configRev) ? s.configRev : "—"));
    txt("appliedChip", "应用 rev " + (Number.isInteger(s.appliedRevision) ? s.appliedRevision : "—"));

    const wf = (s.wifi && typeof s.wifi === "object") ? s.wifi : null;
    if (wf && wf.connected === true) {
      txt("netName", String(wf.ssid || "未知") +
        (wf.vpnGateway ? " · VPN 网关 " + wf.vpnGateway : ""));
      txt("netTag", wf.trusted === true ? (wf.vpnGateway ? "科学 WiFi" : "可信") : "普通 WiFi");
    } else {
      txt("netName", wf && wf.connected === false ? "移动数据 / 未连 WiFi" : "未知");
      txt("netTag", "—");
    }
    const vpnRun = (s.vpn && s.vpn.run) ? String(s.vpn.run) : "";
    txt("vpnState", VPN_LABEL[vpnRun] || (vpnRun || "未知"));
    const pk = (s.path && s.path.kind) ? String(s.path.kind) : "";
    txt("protectPath", pk === "BypassRouterVPN"
      ? ("VPN 网关 · " + ((wf && wf.vpnGateway) || "—"))
      : (pk === "TrustedWifiDirect" ? "WiFi 直连"
        : (pk === "TailscaleVPN" ? "内核 VPN"
          : (pk === "Off" ? "未启用" : "未生效"))));
    const dN = (s.apps && Number.isInteger(s.apps.desired)) ? s.apps.desired : "—";
    const aN = (s.apps && Number.isInteger(s.apps.applied)) ? s.apps.applied : "—";
    txt("appCounts", dN + " / " + aN);

    const cut = (s.link && typeof s.link === "object") ? s.link : {};
    const cutOn = s.autoWifiCut === true;
    const cutSupported = cut.controlSupported === true;
    const phase = cut.leasePhase ? String(cut.leasePhase) : "None";
    const cb = $("autoWifiCut");
    cb.checked = cutOn;
    cb.disabled = !(cutSupported || cutOn);
    txt("cutPhase", PHASE_LABEL[phase] || (cutOn ? "已开启" : "未启用"));
    txt("cutState", cutOn
      ? (phase === "Cut" ? "已自动切断内核 VPN"
        : (phase === "RestorePending" ? "恢复待确认（请点恢复）"
          : (cutSupported ? "已开启（连科学 WiFi 时自动切断）" : "已开启（控制能力未验证）")))
      : (wf && wf.trusted === true ? "当前 WiFi 已标记可信（开关未开，未切断 VPN）" : "未启用"));
    txt("cutHint", cutSupported
      ? "连接「设置」里添加的科学 WiFi 时自动掐断内核 VPN；离开、关闭或卸载时自动恢复，不修改节点配置。"
      : "控制能力未就绪，当前不会自动切断或恢复内核 VPN。");
    $("btnRestoreVpn").disabled = !(phase && phase !== "None");
    $("btnReapply").disabled = !enabled;

    const warns = [];
    if (!latest) warns.push("状态尚未确认（latest=false）。");
    if (capsMissing) warns.push("平台适配器未验证：关键能力缺失，未接管数据面，不会显示“保护中”。");
    if (s.observerHealthy === false) warns.push("网络事件监听未运行（切换网络后可点“重新应用”）。");
    if (Array.isArray(s.issues) && s.issues.length) {
      const reasons = s.issues.slice(0, 3).map(it => (it && it.reason) ? String(it.reason) : String(it)).filter(Boolean);
      if (reasons.length) warns.push("提示：" + reasons.join("；"));
    }
    if (phase === "Cut") warns.push("内核 VPN 已由本模块自动切断（离开科学 WiFi 后自动恢复）。");
    else if (phase === "RestorePending") warns.push("内核 VPN 恢复待确认，请点击上方“手动恢复内核 VPN”。");
    const box = $("warnBox");
    box.textContent = warns.join("\n");
    box.classList.toggle("hidden", warns.length === 0);
    txt("latestHint", latest ? "状态为本地实时快照。如需添加科学 WiFi 或 VPN 网关，请到「设置」页。" : "状态尚未确认；刷新只读取缓存，不触发网络探测。");
  }

  function showStatusError(e) {
    status = null;
    const badge = $("stateBadge");
    badge.textContent = "无法读取状态";
    badge.className = "badge unknown";
    txt("stateLabel", "无法读取状态");
    txt("stateReason", e.message || "核心未运行");
    $("masterToggle").disabled = true;
    $("autoWifiCut").disabled = true;
    $("btnReapply").disabled = true;
    $("btnRestoreVpn").disabled = true;
    txt("latestHint", "未连接到核心控制面；状态不作为判断依据。");
  }

  async function loadStatus() {
    const my = ++statusSeq;
    const s = await read("status");
    if (my !== statusSeq) return null;
    renderStatus(s);
    return s;
  }

  // ---------- 应用页（单列表 + 勾选置顶 + 自动保存） ----------
  function appStatusText(a) {
    if (a.desired !== a.origDesired) return savingApps ? "保存中…" : "待保存…";
    if (a.status === "Applied") return "已生效";
    if (a.status === "Direct") return "直连";
    return a.desired ? "未生效/未知" : "直连/未知";
  }

  function updateSelBadge() {
    const n = apps.filter(a => a.desired).length;
    txt("selCount", savingApps ? "保存中…" : ("已选 " + n));
  }

  function renderApps() {
    updateSelBadge();
    const q = String($("appSearch").value || "").trim().toLowerCase();
    const onlySel = $("chkOnlySelected").checked === true;
    const ufEl = $("userFilter");
    const uf = ufEl && typeof ufEl.value === "string" ? ufEl.value : "";
    const list = $("appList");
    list.replaceChildren();
    const filtered = apps.filter(a => {
      if (uf && uf !== "all" && String(a.user) !== uf) return false;
      if (onlySel && !a.desired) return false;
      if (!q) return true;
      const nm = String(a.name || "").toLowerCase();
      return a.package.toLowerCase().includes(q) || nm.includes(q);
    });
    if (!filtered.length) {
      const p = document.createElement("p");
      p.className = "hint";
      p.textContent = q || onlySel ? "没有匹配的应用" : "没有读取到应用";
      list.appendChild(p);
      return;
    }
    // 排序：已勾选置顶 → 中文名优先 → 字典序
    filtered.sort((a, b) => {
      if (!!a.desired !== !!b.desired) return a.desired ? -1 : 1;
      const acjk = /[\u4e00-\u9fff]/.test(String(a.name || ""));
      const bcjk = /[\u4e00-\u9fff]/.test(String(b.name || ""));
      if (acjk !== bcjk) return acjk ? -1 : 1;
      return String(a.name || a.package).localeCompare(String(b.name || b.package), "zh-CN");
    });
    const CAP = 200;
    const shown = filtered.slice(0, CAP);
    shown.forEach(a => {
      const row = document.createElement("label");
      row.className = "item";
      const meta = document.createElement("div");
      meta.className = "meta";
      const t = document.createElement("strong");
      t.className = "title";
      t.textContent = a.user === 0 ? a.name : (a.name + " · " + userLabel(a.user));
      const sub = document.createElement("span");
      sub.className = "sub";
      sub.textContent = a.package + " · " + appStatusText(a);
      meta.append(t, sub);
      const box = document.createElement("input");
      box.type = "checkbox";
      box.checked = !!a.desired;
      box.addEventListener("change", () => {
        a.desired = box.checked;
        renderApps();
        queueAutoSave();
      });
      row.append(meta, box);
      list.appendChild(row);
    });
    if (filtered.length > CAP) {
      const more = document.createElement("p");
      more.className = "hint";
      more.textContent = "共匹配 " + filtered.length + " 项，仅显示前 " + CAP + " 项；输入搜索关键词可缩小范围。";
      list.appendChild(more);
    }
  }

  // 串行自动保存队列：防止连点多个应用产生 stale_revision 冲突；失败自动回滚
  async function queueAutoSave() {
    if (savingApps) {
      pendingAutoSave = true;
      return;
    }
    savingApps = true;
    updateSelBadge();
    try {
      do {
        pendingAutoSave = false;
        if (appsRev === null) {
          throw new Error("未读取到配置版本，请重新进入应用页");
        }
        const desiredList = apps.filter(a => a.desired);
        const payload = desiredList.map(a =>
          a.user === 0 ? a.package : { package: a.package, user: a.user, pinnedExit: "" }
        );
        const jsonPayload = JSON.stringify(payload);
        if (jsonPayload.length > 3800) {
          throw new Error("勾选数量超出单次保存上限（" + jsonPayload.length + " 字节）");
        }
        const res = await cli("--rev", String(appsRev), "config", "set", "selected", jsonPayload);
        if (!res || res.ok !== true) {
          syncRev(res, "apps");
          throw new Error((res && res.error) || "自动保存失败");
        }
        syncRev(res, "all");
        apps.forEach(a => {
          a.origDesired = a.desired;
          if (res.applied === true) a.status = a.desired ? "Applied" : "Direct";
        });
        if (!pendingAutoSave) {
          toast("已自动保存（已选 " + desiredList.length + " 个）");
        }
      } while (pendingAutoSave);
    } catch (e) {
      pendingAutoSave = false;
      apps.forEach(a => { a.desired = a.origDesired; });
      toast(e.message || "保存失败，已恢复原勾选");
    } finally {
      savingApps = false;
      renderApps();
    }
  }

  async function loadApps() {
    const my = ++appsGen;
    const cfg = await read("config", "get");
    if (my !== appsGen) return;
    appsRev = Number.isInteger(cfg.rev) ? cfg.rev : null;
    const PAGE = 200;
    const next = [];
    const seen = {};
    let lastRes = null;
    let failed = null;
    let total = null;
    for (let page = 0; page < 20; page++) {
      const res = await readSoft("apps", "list", String(next.length), String(PAGE));
      if (my !== appsGen) return;
      lastRes = res;
      if (!res || res.ok !== true || !Array.isArray(res.apps)) { failed = res || { code: "bad_response" }; break; }
      res.apps.forEach(a => {
        if (!a || typeof a.package !== "string") return;
        const user = Number.isInteger(a.user) ? a.user : 0;
        const key = a.package + "#" + user;
        if (seen[key]) return;
        seen[key] = 1;
        const desired = a.desired === true || a.selected === true;
        next.push({
          package: a.package,
          user,
          name: name(a.package),
          desired,
          origDesired: desired,
          status: typeof a.status === "string" ? a.status : "Unknown"
        });
      });
      if (Number.isInteger(res.total)) total = res.total;
      if (res.hasMore !== true || res.apps.length === 0) break;
    }
    if (next.length > 0 || (lastRes && lastRes.ok === true)) {
      const shown = Number.isInteger(total) ? total : next.length;
      const ucount = {};
      next.forEach(a => { ucount[a.user] = (ucount[a.user] || 0) + 1; });
      const ufSel = $("userFilter");
      if (ufSel) {
        const prev = (typeof ufSel.value === "string" && ufSel.value) ? ufSel.value : "0";
        const opts = [];
        const mkOpt = (v, label) => {
          const o = document.createElement("option");
          o.value = v;
          o.textContent = label;
          opts.push(o);
        };
        if (Object.prototype.hasOwnProperty.call(ucount, 0))
          mkOpt("0", "主空间（" + ucount[0] + "）");
        Object.keys(ucount).map(Number).filter(u => u !== 0).sort((a, b) => a - b)
          .forEach(u => mkOpt(String(u), userLabel(u) + "（" + ucount[u] + "）"));
        mkOpt("all", "全部用户（" + next.length + "）");
        ufSel.replaceChildren.apply(ufSel, opts);
        ufSel.value = opts.some(o => o.value === prev) ? prev : (opts[0] ? opts[0].value : "");
      }
      const hasMulti = Object.keys(ucount).length > 1;
      txt("appsSourceHint", "共识别 " + shown + " 个应用" +
        (hasMulti ? "（默认显示主空间，如需分身请在上方切换）" : "") +
        (failed && next.length > 0 ? "；部分分页读取失败(" + (failed.code || "error") + ")" : "") + "。");
    } else {
      const sel = Array.isArray(cfg.selected) ? cfg.selected : [];
      sel.forEach(e => {
        if (!e || typeof e.package !== "string") return;
        const user = Number.isInteger(e.user) ? e.user : 0;
        const key = e.package + "#" + user;
        if (seen[key]) return;
        seen[key] = 1;
        next.push({ package: e.package, user, name: name(e.package), desired: true, origDesired: true, status: "Unknown" });
      });
      const code = (failed && failed.code) || "未实现";
      const emsg = (failed && failed.error) || "未实现";
      txt("appsSourceHint", "应用发现接口不可用（" + code + "）：" + emsg + "；仅显示已保存的勾选。");
    }
    apps = next;
    renderApps();
  }

  // ---------- 设置页（精简：连上 WiFi 填网关添加 + 记录列表修改/删除） ----------
  function renderWifiList() {
    const wl = $("wifiList");
    wl.replaceChildren();
    txt("wifiCount", String(wifiRecords.length));
    if (!wifiRecords.length) {
      const p = document.createElement("p");
      p.className = "hint";
      p.textContent = "暂无记录，连上 WiFi 后在上方添加 VPN 网关。";
      wl.appendChild(p);
      return;
    }
    wifiRecords.forEach((w, idx) => {
      const ssid = String((w && w.ssid) || "未知");
      const vgw = (w && typeof w.vpnGateway === "string") ? w.vpnGateway : "";
      const row = document.createElement("div");

      if (editingWifiIdx === idx) {
        row.className = "wifi-row editing";
        const meta = document.createElement("div");
        meta.className = "meta";
        const t = document.createElement("strong");
        t.className = "title";
        t.textContent = ssid;
        meta.appendChild(t);

        const ctrl = document.createElement("div");
        ctrl.className = "wifi-edit-ctrl";
        const gwInput = document.createElement("input");
        gwInput.type = "text";
        gwInput.placeholder = "VPN 网关如 192.168.5.2";
        gwInput.value = vgw;

        const saveBtn = document.createElement("button");
        saveBtn.type = "button";
        saveBtn.className = "btn primary sm";
        saveBtn.textContent = "保存";
        saveBtn.addEventListener("click", () => act(saveBtn, async () => {
          if (cfgRev === null) throw new Error("未读取到配置版本，请重新进入设置页");
          const val = String(gwInput.value || "").trim();
          if (val && !validV4(val))
            throw new Error("VPN 网关须为合法 IPv4（如 192.168.5.2）或留空");
          const res = await cli("--rev", String(cfgRev), "wifi", "gateway", String(idx), val || "clear");
          if (!res || res.ok !== true) {
            syncRev(res, "cfg");
            throw new Error((res && res.error) || "保存失败");
          }
          syncRev(res, "all");
          editingWifiIdx = -1;
          toast(val ? ("已更新：" + ssid + " → " + val) : ("已清除网关：" + ssid));
          await loadSettings().catch(() => {});
        }));

        const cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "btn secondary sm";
        cancelBtn.textContent = "取消";
        cancelBtn.addEventListener("click", () => {
          editingWifiIdx = -1;
          renderWifiList();
        });

        ctrl.append(gwInput, saveBtn, cancelBtn);
        row.append(meta, ctrl);
      } else {
        row.className = "wifi-row";
        const meta = document.createElement("div");
        meta.className = "meta";
        const t = document.createElement("strong");
        t.className = "title";
        t.textContent = ssid;
        const sub = document.createElement("span");
        sub.className = "sub";
        sub.textContent = vgw ? ("VPN 网关 " + vgw) : "未设 VPN 网关（直连）";
        meta.append(t, sub);

        const btns = document.createElement("div");
        btns.className = "wifi-row-btns";
        const editBtn = document.createElement("button");
        editBtn.type = "button";
        editBtn.className = "btn secondary sm";
        editBtn.textContent = "修改";
        editBtn.addEventListener("click", () => {
          editingWifiIdx = idx;
          renderWifiList();
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn danger sm";
        delBtn.textContent = "删除";
        delBtn.addEventListener("click", () => act(delBtn, async () => {
          if (typeof window.confirm === "function" && !window.confirm("确认删除「" + ssid + "」？")) return;
          if (cfgRev === null) throw new Error("未读取到配置版本，请重新进入设置页");
          const res = await cli("--rev", String(cfgRev), "wifi", "unmark", String(idx));
          if (!res || res.ok !== true) {
            syncRev(res, "cfg");
            throw new Error((res && res.error) || "删除失败");
          }
          syncRev(res, "all");
          editingWifiIdx = -1;
          toast("已删除：" + ssid);
          await loadSettings().catch(() => {});
        }));

        btns.append(editBtn, delBtn);
        row.append(meta, btns);
      }
      wl.appendChild(row);
    });
  }

  async function loadSettings() {
    const cfg = await read("config", "get");
    cfgRev = Number.isInteger(cfg.rev) ? cfg.rev : null;
    editingWifiIdx = -1;

    const wr = await readSoft("wifi", "list");
    const gwEl = $("wifiAddVpnGw");
    const addBtn = $("btnAddWifi");
    if (wr && wr.ok === true) {
      const cur = (wr.wifi && typeof wr.wifi === "object") ? wr.wifi : null;
      lastWifiCur = (cur && cur.connected === true && cur.ssid) ? cur : null;
      wifiRecords = Array.isArray(wr.trusted) ? wr.trusted : [];
      if (lastWifiCur) {
        txt("wifiCurrent", String(lastWifiCur.ssid));
        const exist = wifiRecords.find(w => w && w.ssid === lastWifiCur.ssid);
        gwEl.disabled = false;
        addBtn.disabled = false;
        addBtn.textContent = exist ? "更新" : "添加";
        gwEl.placeholder = (exist && exist.vpnGateway)
          ? ("当前 " + exist.vpnGateway + "，输入新网关")
          : "VPN 网关（如 192.168.5.2）";
      } else {
        txt("wifiCurrent", "未连接 WiFi");
        gwEl.disabled = true;
        addBtn.disabled = true;
        addBtn.textContent = "添加";
        gwEl.placeholder = "请先连接 WiFi";
      }
      renderWifiList();
    } else {
      lastWifiCur = null;
      wifiRecords = [];
      txt("wifiCurrent", "无法读取 WiFi");
      gwEl.disabled = true;
      addBtn.disabled = true;
      const wl = $("wifiList");
      wl.replaceChildren();
      const p = document.createElement("p");
      p.className = "hint";
      p.textContent = "科学 WiFi 接口不可用（" + ((wr && wr.code) || "unsupported") + "）：" + ((wr && wr.error) || "未实现");
      wl.appendChild(p);
    }
  }

  // ---------- 事件绑定（无定时刷新） ----------
  document.querySelectorAll(".tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".page").forEach(p =>
        p.classList.toggle("active", p.id === "page-" + btn.dataset.page));
      const load = { status: loadStatus, apps: loadApps, settings: loadSettings }[btn.dataset.page];
      if (load) load().catch(e => toast(e.message));
    });
  });

  $("masterToggle").addEventListener("change", () => act($("masterToggle"), async () => {
    const on = $("masterToggle").checked;
    let ok = false;
    try {
      const rev = status && Number.isInteger(status.configRev) ? status.configRev : null;
      if (rev === null) throw new Error("未读取到配置版本，请先刷新状态");
      const res = await cli("--rev", String(rev), "config", "set", "enabled", on ? "1" : "0");
      if (!res || res.ok !== true) {
        syncRev(res, "all");
        throw new Error((res && res.error) || "提交失败");
      }
      syncRev(res, "all");
      ok = true;
    } finally {
      if (!ok) $("masterToggle").checked = !on;
    }
    toast(on ? "已开启保护（仅已勾选应用走 VPN）" : "已关闭保护（如有自动切断已自动恢复内核 VPN）");
    await loadStatus().catch(() => {});
  }));

  $("autoWifiCut").addEventListener("change", () => act($("autoWifiCut"), async () => {
    const on = $("autoWifiCut").checked;
    let ok = false;
    try {
      const rev = status && Number.isInteger(status.configRev) ? status.configRev : null;
      if (rev === null) throw new Error("未读取到配置版本，请先刷新状态");
      if (on && !(status && status.link && status.link.controlSupported === true))
        throw new Error("控制能力未验证，不允许开启自动切断");
      const res = await cli("--rev", String(rev), "config", "set", "autoWifiCut", on ? "1" : "0");
      if (!res || res.ok !== true) {
        syncRev(res, "all");
        throw new Error((res && res.error) || "提交失败");
      }
      syncRev(res, "all");
      ok = true;
    } finally {
      if (!ok) $("autoWifiCut").checked = !on;
    }
    toast(on ? "已开启自动切断内核 VPN" : "已关闭自动切断");
    await loadStatus().catch(() => {});
  }));

  $("btnRestoreVpn").addEventListener("click", () => act($("btnRestoreVpn"), async () => {
    const res = await cli("vpn", "restore");
    toast(res && res.ok === true ? "已提交恢复请求" : ((res && res.error) || "恢复未执行"));
    await loadStatus().catch(() => {});
  }));

  $("btnRefresh").addEventListener("click", () => act($("btnRefresh"), async () => {
    try { await loadStatus(); } catch (e) { showStatusError(e); throw e; }
  }));

  $("btnReapply").addEventListener("click", () => act($("btnReapply"), async () => {
    const rev = status && Number.isInteger(status.configRev) ? status.configRev : null;
    if (rev === null) throw new Error("未读取到配置版本，请先刷新状态");
    const res = await cli("--rev", String(rev), "apply");
    if (!res || res.ok !== true) {
      syncRev(res, "all");
      throw new Error((res && res.error) || "重新应用请求失败");
    }
    toast(res.applied === true ? "已重新应用并校验通过" : (res.note || "已提交重新应用请求"));
    await loadStatus().catch(() => {});
  }));

  $("appSearch").addEventListener("input", renderApps);
  $("chkOnlySelected").addEventListener("change", renderApps);
  $("userFilter").addEventListener("change", renderApps);

  $("btnAddWifi").addEventListener("click", () => act($("btnAddWifi"), async () => {
    if (!lastWifiCur || !lastWifiCur.ssid) throw new Error("请先连接 WiFi");
    if (cfgRev === null) throw new Error("未读取到配置版本，请重新进入设置页");
    const ssid = String(lastWifiCur.ssid).trim();
    const vpnGw = String($("wifiAddVpnGw").value || "").trim();
    if (!vpnGw) throw new Error("请先填写 VPN 网关（如 192.168.5.2）");
    if (!validV4(vpnGw)) throw new Error("VPN 网关须为合法 IPv4（如 192.168.5.2）");
    const res = await cli("--rev", String(cfgRev), "wifi", "add", ssid, vpnGw);
    if (!res || res.ok !== true) {
      syncRev(res, "cfg");
      throw new Error((res && res.error) || "添加失败");
    }
    syncRev(res, "all");
    $("wifiAddVpnGw").value = "";
    toast("已保存：" + ssid + " → " + vpnGw);
    await loadSettings().catch(() => {});
  }));

  loadStatus().catch(e => {
    showStatusError(e);
    toast(e.message);
  });
})();
