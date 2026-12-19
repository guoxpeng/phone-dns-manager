// ui_mock_test.js — I/O 隔离的 UI 合同测试（Node 内置 vm，无第三方依赖）
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");

const APP = fs.readFileSync(path.join(__dirname, "..", "webroot", "app.js"), "utf8");
const HTML = fs.readFileSync(path.join(__dirname, "..", "webroot", "index.html"), "utf8");

let passed = 0;
let failed = 0;
const failures = [];
function check(cond, name) {
  if (cond) { passed++; }
  else { failed++; failures.push(name); console.error("FAIL:", name); }
}
const tick = () => new Promise((r) => setTimeout(r, 8));

function makeEl(id, tag) {
  const el = {
    id: id || "", tagName: (tag || "div").toUpperCase(), textContent: "", value: "",
    checked: false, disabled: false, className: "", placeholder: "", dataset: {}, children: [],
    listeners: {},
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    async fire(ev) { for (const fn of (this.listeners[ev] || [])) await fn({ target: this }); },
    append(...n) { this.children.push(...n); },
    appendChild(n) { this.children.push(n); return n; },
    replaceChildren(...n) { this.children = [...n]; },
  };
  el.classList = {
    _s: new Set(),
    add(c) { this._s.add(c); },
    remove(c) { this._s.delete(c); },
    toggle(c, f) { if (f === undefined) f = !this._s.has(c); if (f) this._s.add(c); else this._s.delete(c); },
    contains(c) { return this._s.has(c); },
  };
  return el;
}

function boot(execHandler) {
  const els = new Map();
  const tabs = ["status", "apps", "settings"].map((p) => {
    const e = makeEl("tab-" + p, "button");
    e.dataset.page = p;
    return e;
  });
  const pages = ["status", "apps", "settings"].map((p) => makeEl("page-" + p, "section"));
  pages[0].classList.add("active");
  const document = {
    getElementById(id) { if (!els.has(id)) els.set(id, makeEl(id)); return els.get(id); },
    createElement(tag) { return makeEl("", tag); },
    querySelectorAll(sel) { return sel === ".tab" ? tabs : sel === ".page" ? pages : []; },
  };
  const win = {
    ksu: { exec: (cmd, _opt, cbName) => execHandler(cmd, (code, out, err) => {
      const fn = win[cbName];
      if (typeof fn === "function") fn(code, out, err);
    }) },
    APP_NAMES: { "com.a": "应用甲", "com.b": "应用乙", "com.c": "丙应用" },
    confirm: () => true,
  };
  win.window = win;
  let setIntervalUsed = 0;
  const ctx = vm.createContext({
    window: win, document, JSON, String, Number, Array, Object, Error, Promise, console,
    setTimeout, clearTimeout,
    setInterval: () => { setIntervalUsed++; return 0; },
  });
  vm.runInContext(APP, ctx, { filename: "app.js" });
  const el = (id) => document.getElementById(id);
  return { el, tabs, pages, win, get setIntervalUsed() { return setIntervalUsed; } };
}

const mkStatus = (over = {}) => Object.assign({
  ok: true, version: "V3.2-rc11-slim", mode: "off", enabled: false, abroad: false,
  latest: true, configRev: 5, desiredRevision: 5, appliedRevision: 0, applied: false,
  capabilitiesMissing: true, observerHealthy: false, autoWifiCut: false,
  wifi: null, vpn: { run: "Unknown" }, path: null,
  dns: { proof: "Unknown" }, ipv6: { protected: "Unknown", direct: "Unknown" },
  apps: { desired: 0, applied: 0 }, issues: [],
  link: { leasePhase: "None", controlSupported: false },
  note: "adapter unverified",
}, over);

async function testHtmlSimplification() {
  check(!/btnMarkWifi/.test(HTML), "no btnMarkWifi on status page");
  check(!/高级（备份与诊断）/.test(HTML), "no Advanced card in settings");
  check(!/selectedList|selectedChips|btnToggleSelected/.test(HTML), "no separate selected apps card");
  check(!/btnSaveApps|btnReloadApps/.test(HTML), "no manual save/reload buttons in apps page");
  check(!/btnFillWifi|btnWifiList|wifiAddSsid/.test(HTML), "no fill/refresh/ssid input in settings page");
  check(/wifiList/.test(HTML) && /wifiAddVpnGw/.test(HTML) && /btnAddWifi/.test(HTML),
    "settings has vpnGateway input, add button, and records list");
}

async function testStatusErrorAndChinese() {
  let pending = [];
  const app = boot((cmd, cb) => pending.push(cb));
  pending.shift()(1, JSON.stringify({ ok: false, code: "no_socket", error: "核心未运行" }), "");
  await tick();
  check(app.el("stateLabel").textContent === "无法读取状态", "no_socket -> 无法读取状态");
  check(app.el("masterToggle").disabled === true, "masterToggle disabled on error");
  check(app.el("btnReapply").disabled === true, "btnReapply disabled on error");
  check(app.setIntervalUsed === 0, "no setInterval");

  app.el("btnRefresh").fire("click");
  await tick();
  pending.shift()(0, JSON.stringify(mkStatus({
    mode: "on", enabled: true, applied: true, latest: true, capabilitiesMissing: false,
    observerHealthy: true, autoWifiCut: true,
    wifi: { connected: true, ssid: "xiuche", vpnGateway: "192.168.5.2", trusted: true },
    vpn: { run: "CutByModule" }, path: { kind: "BypassRouterVPN" },
    link: { leasePhase: "Cut", controlSupported: true },
  })), "");
  await tick();
  check(app.el("stateBadge").textContent === "保护中", "verified -> 保护中");
  check(app.el("vpnState").textContent === "已自动切断", "vpnState Chinese");
  check(app.el("cutPhase").textContent === "已切断", "cutPhase Chinese");
  check(app.el("btnReapply").disabled === false, "btnReapply enabled when on");
}

async function testAutoSaveAndSortOnTop() {
  const calls = [];
  let pending = [];
  const app = boot((cmd, cb) => { calls.push(cmd); pending.push(cb); });
  pending.shift()(0, JSON.stringify(mkStatus({ configRev: 4 })), "");
  await tick();
  app.tabs[1].fire("click");
  await tick();
  pending.shift()(0, JSON.stringify({ ok: true, rev: 4, enabled: true, selected: [] }), "");
  await tick();
  pending.shift()(0, JSON.stringify({
    ok: true, total: 3, offset: 0, limit: 200, hasMore: false, truncated: false,
    apps: [
      { package: "com.a", user: 0, uid: 10001, selected: false, desired: false, status: "Direct" },
      { package: "com.b", user: 0, uid: 10002, selected: false, desired: false, status: "Direct" },
      { package: "com.c", user: 0, uid: 10003, selected: true, desired: true, status: "Applied" },
    ]
  }), "");
  await tick();
  // 丙应用 is selected -> must be sorted first!
  check(app.el("appList").children[0].children[0].children[0].textContent === "丙应用",
    "initially selected app sorted to top");
  check(app.el("selCount").textContent === "已选 1", "selCount shows 已选 1");

  // Click checkbox on 应用乙 (com.b) -> triggers auto-save and sorts up
  calls.length = 0; pending = [];
  const rowB = app.el("appList").children.find(r => r.children[0].children[0].textContent === "应用乙");
  const boxB = rowB.children[1];
  boxB.checked = true;
  await boxB.fire("change");
  await tick();
  check(calls.length === 1 && /'--rev' '4' 'config' 'set' 'selected'/.test(calls[0]),
    "checking app triggers immediate auto-save with --rev 4");
  check(calls[0].includes('["com.b","com.c"]') || calls[0].includes('["com.c","com.b"]'),
    "user 0 apps serialized as compact strings");
  // While first save is in flight, toggle 应用甲 (com.a) -> queued!
  const rowA = app.el("appList").children.find(r => r.children[0].children[0].textContent === "应用甲");
  rowA.children[1].checked = true;
  await rowA.children[1].fire("change");
  await tick();
  check(calls.length === 1, "second toggle while saving is serialized (no concurrent stale_revision)");
  check(app.el("selCount").textContent === "保存中…", "badge shows 保存中…");

  // Complete first save (rev -> 5)
  pending.shift()(0, JSON.stringify({ ok: true, code: "config_updated", desiredRevision: 5, applied: true }), "");
  await tick();
  check(calls.length === 2 && /'--rev' '5' 'config' 'set' 'selected'/.test(calls[1]),
    "queued second save automatically runs with new rev 5");
  check(calls[1].includes('"com.a"') && calls[1].includes('"com.b"') && calls[1].includes('"com.c"'),
    "queued save includes all 3 selected apps");
  pending.shift()(0, JSON.stringify({ ok: true, code: "config_updated", desiredRevision: 6, applied: true }), "");
  await tick();
  check(app.el("selCount").textContent === "已选 3", "badge restored to 已选 3 after save");
  check(app.el("appList").children[0].children[0].children[0].textContent === "丙应用",
    "selected apps stay sorted on top");

  // Failure rollback test: uncheck 丙应用 and fail save
  calls.length = 0; pending = [];
  const boxC = app.el("appList").children[0].children[1];
  boxC.checked = false;
  await boxC.fire("change");
  await tick();
  pending.shift()(1, JSON.stringify({ ok: false, code: "rpc_failed", error: "模拟失败" }), "");
  await tick();
  check(app.el("selCount").textContent === "已选 3", "failed auto-save rolls back selection count");
}

async function testSettingsSimplified() {
  const calls = [];
  let pending = [];
  const app = boot((cmd, cb) => { calls.push(cmd); pending.push(cb); });
  pending.shift()(0, JSON.stringify(mkStatus({ configRev: 8 })), "");
  await tick();
  app.tabs[2].fire("click");
  await tick();
  pending.shift()(0, JSON.stringify({ ok: true, rev: 8, enabled: true, trustedWifi: [], selected: [] }), "");
  await tick();
  pending.shift()(0, JSON.stringify({
    ok: true,
    wifi: { connected: true, ssid: "xiuche", gateway: "192.168.5.1", trusted: false },
    trusted: [{ ssid: "oldwifi", gateway: "192.168.1.1", vpnGateway: "192.168.1.2" }],
    note: ""
  }), "");
  await tick();
  check(app.el("wifiCurrent").textContent === "xiuche", "shows current connected wifi ssid");
  check(app.el("btnAddWifi").textContent === "添加" && app.el("btnAddWifi").disabled === false,
    "add button enabled when connected to new wifi");
  check(app.el("wifiList").children.length === 1, "renders 1 saved record");
  const btns = app.el("wifiList").children[0].children[1];
  check(btns.children[0].textContent === "修改" && btns.children[1].textContent === "删除",
    "record row has 修改 and 删除 buttons");

  // Click 修改 -> inline edit mode
  btns.children[0].fire("click");
  const editCtrl = app.el("wifiList").children[0].children[1];
  check(editCtrl.children.length === 3 && editCtrl.children[1].textContent === "保存" && editCtrl.children[2].textContent === "取消",
    "inline edit shows input + 保存 + 取消");
  calls.length = 0; pending = [];
  editCtrl.children[0].value = "192.168.1.99";
  editCtrl.children[1].fire("click");
  await tick();
  check(calls.length === 1 && /'--rev' '8' 'wifi' 'gateway' '0' '192\.168\.1\.99'/.test(calls[0]),
    "inline save sends wifi gateway command");
  pending.shift()(0, JSON.stringify({ ok: true, code: "config_updated", desiredRevision: 9 }), "");
  await tick();
  for (let i = 0; i < 6 && pending.length; i++) {
    pending.shift()(1, JSON.stringify({ ok: false, code: "test_end", error: "end" }), "");
    await tick();
  }
}

(async () => {
  await testHtmlSimplification();
  await testStatusErrorAndChinese();
  await testAutoSaveAndSortOnTop();
  await testSettingsSimplified();
  console.log(`UI MOCK PASS: ${passed}  FAIL: ${failed}`);
  if (failures.length) console.log("failed:", failures.join(" | "));
  process.exit(failed === 0 ? 0 : 1);
})();
