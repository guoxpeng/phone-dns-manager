// control.hpp — V3.2 控制面协议核心（不依赖 socket，可在主机单元测试）
//
// 整改要点（对应审核 P0-02 / P0-03）：
//   · 严格 JSON 解析（json.hpp），禁用字符串搜索猜字段；
//   · 唯一配置事实源 ConfigStore（CAS + 持久化），APP/status 都从它读取；
//   · 所有变更必须携带 expectedRevision（CAS）与 opId（幂等去重）；
//   · 重复同 opId + 同请求 → 返回原结果；同 opId 不同请求 → opid_conflict；
//   · 未验证后端绝不报告 applied=true；错误全部带机器可读 code；
//   · 响应 envelope: {ok, code, error, ...}。
#pragma once

#include "json.hpp"
#include "platform_stub.hpp"
#include "dataplane.hpp"
#include "vpn_cut.hpp"
#include "pdm/core.hpp"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#if defined(__unix__) || defined(__ANDROID__) || defined(__APPLE__)
#include <sys/stat.h>
#endif

namespace pdm {
namespace control {

inline constexpr std::size_t kMaxLine = 4096;
inline constexpr std::size_t kOpCacheMax = 128;
inline constexpr const char* kVersion = "V3.2-rc11-slim";

class DaemonCore {
public:
    DaemonCore() = default;
    DaemonCore(const DaemonCore&) = delete;
    DaemonCore& operator=(const DaemonCore&) = delete;
    ~DaemonCore() { shutdown(); }

    // path: 配置持久化文件；不存在 = 默认（全部关闭）；损坏 = fail-closed 返回 false
    bool init(const std::string& configPath, std::string& err) {
        if (!store_.load(configPath, err)) return false;
        cfgPath_ = configPath;
        {
            std::error_code ec;
            const std::filesystem::path parent = std::filesystem::path(configPath).parent_path();
            const std::string rootDir = parent.empty() ? std::string() : parent.string();
            if (!rootDir.empty() && std::filesystem::is_directory(rootDir, ec))
                vpnCut_.init(rootDir);
            else
                vpnCut_.init(std::string());
        }
        logLine("core init rev=" + std::to_string(store_.revision()));
        dp_.setReapply([this] { reapplyDataPlane(); });
        dp_.startWatcher();
        reapplyDataPlane();
        return true;
    }

    // 重新计算并应用分流 + 内核 VPN 自动切断/恢复（配置/网络变化时调用；串行化）
    void reapplyDataPlane() {
        std::lock_guard<std::mutex> lk(reapplyMu_);
        const ConfigState s = store_.snapshot();
        dp_.apply(s, sysRoot_);
        const DataPlane::Stat ds0 = dp_.status();
        const bool wantProtect = s.core.enabled && !s.core.abroad;
        const std::string vcLog = vpnCut_.sync(wantProtect, s.core.autoWifiCut, ds0.wifiTrusted, ds0.wifiSsid);
        if (!vcLog.empty()) {
            logLine(vcLog);
            dp_.apply(s, sysRoot_);
        }
        const DataPlane::Stat ds = dp_.status();
        if (ds.applied != lastDpApplied_ || (ds.applied && ds.appliedRev != lastDpRev_) ||
            ds.note != lastDpNote_) {
            lastDpApplied_ = ds.applied;
            lastDpRev_ = ds.appliedRev;
            lastDpNote_ = ds.note;
            logLine(std::string("dataplane applied=") + (ds.applied ? "true" : "false") +
                    " rev=" + std::to_string(ds.appliedRev) + " local=" + ds.localTable +
                    " sel=" + std::to_string(ds.selRules) + " bypass=" +
                    std::to_string(ds.bypassRules) + " v6sel=" + std::to_string(ds.v6SelRules) +
                    " v6bypass=" + std::to_string(ds.v6BypassRules) + " note=" + ds.note);
        }
    }

    // 测试/隔离用：系统文件前缀（默认空 = 绝对路径 /data/system/packages.list、/data/user/）
    void setSysRoot(const std::string& prefix) { sysRoot_ = prefix; }

    void shutdown() {
        stopping_.store(true);
        dp_.shutdown();
        vpnCut_.restoreIfOwned();
    }

    bool stopping() const { return stopping_.load(); }

    std::string handleLine(const std::string& raw) {
        if (raw.size() > kMaxLine) return errJson("frame_too_large", "请求超过 4096 字节上限");
        std::string line = raw;
        trim(line);
        if (line.empty()) return errJson("invalid_json", "空请求");

        json::Value req;
        std::string jerr;
        if (!json::parse(line, req, jerr) || !req.isObject())
            return errJson("invalid_json", "请求不是合法 JSON 对象");

        const json::Value* opv = nullptr;
        if (!getField(req, "op", opv) || !opv->isString())
            return errJson("invalid_request", "缺少字符串字段 op");
        const std::string op = opv->str;

        if (op == "status") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return opStatus();
        }
        if (op == "config.get") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return opConfigGet();
        }
        if (op == "config.set") return opConfigSet(req, line);
        if (op == "apply") return opApply(req, line);
        if (op == "operation.get") {
            if (!onlyKeys(req, {"op", "id"})) return unknownKey(req, {"op", "id"});
            const json::Value* idv = nullptr;
            if (!getField(req, "id", idv) || !idv->isString() || !validOpId(idv->str))
                return errJson("invalid_arg", "id 须为 8-64 位 [A-Za-z0-9_-]");
            return opOperationGet(idv->str);
        }
        if (op == "diag") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return opDiag();
        }
        if (op == "shutdown") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            logLine("shutdown requested");
            stopping_.store(true);
            return okWith("\"code\":\"shutdown_accepted\"");
        }
        if (op == "logs") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return opLogs();
        }
        if (op == "logs.clear") return opLogsClear(req, line);
        if (op == "wifi.list") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return opWifiList();
        }
        if (op == "apps.list" || op == "apps.installed") {
            return opAppsList(req);
        }
        if (op == "backup") return opBackup(req, line);
        if (op == "restore.preview") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return opRestorePreview();
        }
        if (op == "restore") return opRestore(req, line);
        if (op == "dns.guard.get") {
            if (!onlyKeys(req, {"op"})) return unknownKey(req, {"op"});
            return "{\"ok\":true,\"guard\":" + dnsGuardJson() + "}";
        }
        if (op == "wifi.mark") return opWifiMark(req, line);
        if (op == "wifi.add") return opWifiAdd(req, line);
        if (op == "wifi.unmark") return opWifiUnmark(req, line);
        if (op == "wifi.set_gateway") return opWifiSetGateway(req, line);
        if (op == "vpn.restore") {
            if (!onlyKeys(req, {"op", "opId"})) return unknownKey(req, {"op", "opId"});
            return opVpnRestore(req, line);
        }
        return errJson("unsupported_op", "未知 op: " + op);
    }

    // 供状态/诊断测试读取唯一事实源（不改变任何状态）
    ConfigStore& storeRef() { return store_; }

private:
    struct CacheEntry {
        std::string request;
        std::string response;
    };

    static void trim(std::string& s) {
        while (!s.empty()) {
            char c = s.back();
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t') s.pop_back();
            else break;
        }
        std::size_t i = 0;
        while (i < s.size()) {
            char c = s[i];
            if (c == ' ' || c == '\t') ++i;
            else break;
        }
        if (i) s.erase(0, i);
    }

    static std::string boolStr(bool b) { return b ? "true" : "false"; }

    static std::string wifiObjJson(bool connected, const std::string& ssid, const std::string& gw,
                                   const std::string& iface, bool trusted, bool autoCut,
                                   const std::string& vpnGw = "") {
        std::string o = "{\"connected\":";
        o += connected ? "true" : "false";
        o += ",\"ssid\":\"" + json::escape(ssid) + "\"";
        o += ",\"gateway\":\"" + json::escape(gw) + "\"";
        o += ",\"vpnGateway\":\"" + json::escape(vpnGw) + "\"";
        o += ",\"iface\":\"" + json::escape(iface) + "\"";
        o += ",\"trusted\":" + std::string(trusted ? "true" : "false");
        o += ",\"cutEligible\":" + std::string((trusted && autoCut) ? "true" : "false");
        o += "}";
        return o;
    }

    static std::string wifiV6ProofJson(const DataPlane::Stat& ds) {
        std::string o = "{\"protected\":\"";
        o += (ds.applied && ds.ipv6Protected) ? "Verified" : "Unknown";
        o += "\",\"direct\":\"";
        o += (ds.applied && ds.ipv6Direct) ? "Verified" : "Unknown";
        o += "\"}";
        return o;
    }

    std::string dnsGuardJson() const {
        const ConfigState s = store_.snapshot();
        return std::string("{\"desired\":") + boolStr(s.dnsGuard) +
               ",\"active\":false,\"verified\":false,\"host\":\"" +
               json::escape(s.dnsGuardHost) +
               "\",\"systemMode\":\"auto\",\"systemSpecifier\":\"\",\"note\":\"后台自动防 DNS 污染（旁路由转发 + 拦截 DoT/IPv6 绕过）\"}";
    }

    static std::string errJson(const std::string& code, const std::string& msg) {
        return "{\"ok\":false,\"code\":\"" + json::escape(code) + "\",\"error\":\"" +
               json::escape(msg) + "\"}";
    }
    static std::string okWith(const std::string& fields) {
        return "{\"ok\":true," + fields + "}";
    }
    static std::string staleRev(std::uint64_t rev) {
        return "{\"ok\":false,\"code\":\"stale_revision\",\"currentRev\":" + std::to_string(rev) +
               ",\"error\":\"配置版本已变化，请刷新后重新确认\"}";
    }

    static bool validOpId(const std::string& s) {
        if (s.size() < 8 || s.size() > 64) return false;
        for (char ch : s) {
            const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                            (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
            if (!ok) return false;
        }
        return true;
    }
    static bool getField(const json::Value& obj, const char* key, const json::Value*& out) {
        auto it = obj.obj.find(key);
        if (it == obj.obj.end()) return false;
        out = &it->second;
        return true;
    }
    static bool getIntField(const json::Value& obj, const char* key, long long& out) {
        const json::Value* v = nullptr;
        if (!getField(obj, key, v) || !v->isNumber()) return false;
        out = v->num;
        return true;
    }
    static bool onlyKeys(const json::Value& v, std::initializer_list<const char*> allowed) {
        for (const auto& kv : v.obj) {
            bool ok = false;
            for (const char* a : allowed) {
                if (kv.first == a) { ok = true; break; }
            }
            if (!ok) return false;
        }
        return true;
    }
    static std::string unknownKey(const json::Value& v, std::initializer_list<const char*> allowed) {
        for (const auto& kv : v.obj) {
            bool ok = false;
            for (const char* a : allowed) {
                if (kv.first == a) { ok = true; break; }
            }
            if (!ok) return errJson("unknown_field", "未知字段: " + kv.first);
        }
        return errJson("unknown_field", "未知字段");
    }

    // ---------- opId 去重缓存（进程内，上限 128，重启清空） ----------
    bool cacheHit(const std::string& opid, const std::string& line, std::string& resp) {
        auto it = opCache_.find(opid);
        if (it == opCache_.end()) return false;
        if (it->second.request != line) {
            resp = errJson("opid_conflict", "opId 已被不同请求使用");
            return true;
        }
        resp = it->second.response;
        return true;
    }
    void cacheStore(const std::string& opid, const std::string& line, const std::string& resp) {
        if (opCache_.find(opid) != opCache_.end()) return;
        while (opOrder_.size() >= kOpCacheMax) {
            const std::string& old = opOrder_.front();
            opCache_.erase(old);
            opOrder_.pop_front();
        }
        opCache_[opid] = CacheEntry{line, resp};
        opOrder_.push_back(opid);
    }

    // ---------- 响应构造 ----------
    std::string opStatus() {
        const ConfigState s = store_.snapshot();
        const DataPlane::Stat ds = dp_.status();
        const char* mode = !s.core.enabled ? "off" : (s.core.abroad ? "bypass" : "on");
        const bool latest = true;

        std::string issues = "[";
        bool firstIssue = true;
        for (const std::string& it : ds.issues) {
            if (!firstIssue) issues += ",";
            firstIssue = false;
            issues += "{\"package\":\"\",\"user\":0,\"reason\":\"" + json::escape(it) + "\"}";
            if (issues.size() > 1200) break;
        }
        issues += "]";

        const bool capsMissing = !ds.applied;
        std::string r;
        r.reserve(1024);
        r += "{\"ok\":true,\"version\":\"" + std::string(kVersion) + "\"";
        r += ",\"mode\":\"" + std::string(mode) + "\"";
        r += ",\"enabled\":" + boolStr(s.core.enabled);
        r += ",\"abroad\":" + boolStr(s.core.abroad);
        r += ",\"latest\":" + boolStr(latest);
        r += ",\"configRev\":" + std::to_string(s.core.rev);
        r += ",\"desiredRevision\":" + std::to_string(s.core.rev);
        r += ",\"appliedRevision\":" + std::to_string(ds.applied ? ds.appliedRev : 0);
        r += ",\"applied\":" + boolStr(ds.applied);
        r += ",\"capabilitiesMissing\":" + boolStr(capsMissing);
        r += ",\"observerHealthy\":" + boolStr(dp_.watcherAlive());
        r += ",\"autoWifiCut\":" + boolStr(s.core.autoWifiCut);
        const VpnCutController::Stat vcs = vpnCut_.status();
        r += ",\"wifi\":" + wifiObjJson(ds.wifiConnected, ds.wifiSsid, ds.wifiGateway,
                                        ds.wifiIface, ds.wifiTrusted, s.core.autoWifiCut,
                                        ds.wifiVpnGateway);
        const std::string vpnRunStr = (vcs.leasePhase == "Cut")
                                          ? "CutByModule"
                                          : (ds.vpnReady ? "Running" : "Unknown");
        r += ",\"vpn\":{\"run\":\"" + vpnRunStr + "\"}";
        r += ",\"path\":";
        if (ds.applied && ds.pathKind != "Unknown")
            r += "{\"kind\":\"" + json::escape(ds.pathKind) + "\"}";
        else
            r += "null";
        r += ",\"dns\":{\"proof\":\"Unknown\",\"guard\":" + dnsGuardJson() +
             "},\"ipv6\":" + wifiV6ProofJson(ds);
        r += ",\"apps\":{\"desired\":" + std::to_string(s.core.selected.size()) + ",\"applied\":" +
             std::to_string(ds.applied ? s.core.selected.size() : 0) + "}";
        r += ",\"issues\":" + issues;
        r += ",\"link\":{\"leasePhase\":\"" + json::escape(vcs.leasePhase) +
             "\",\"controlSupported\":" + boolStr(vcs.controlSupported) + "}";
        std::string note = ds.note.empty() ? std::string(capabilityNotice()) : ds.note;
        if (vcs.leasePhase == "Cut")
            note += "；内核 VPN 已自动切断（可信 WiFi：" + vcs.cutSsid + "）";
        else if (vcs.leasePhase == "RestorePending")
            note += "；⚠️ 内核 VPN 恢复待确认，请检查或点恢复";
        else if (ds.pathKind == "BypassRouterVPN")
            note += "；已走旁路由 VPN 网关 " + ds.wifiVpnGateway;
        else if (ds.pathKind == "TrustedWifiDirect")
            note += "；可信 WiFi 旁路由直连已生效（未切断手机 VPN）";
        else if (s.core.autoWifiCut && ds.wifiTrusted && !vcs.controlSupported)
            note += "；当前 WiFi 已标记可信（自动切断控制不可用）";
        r += ",\"note\":\"" + json::escape(note) + "\"}";
        return r;
    }

    std::string opConfigGet() {
        const ConfigState s = store_.snapshot();
        std::string sel = "[";
        for (std::size_t i = 0; i < s.core.selected.size(); ++i) {
            const Selected& e = s.core.selected[i];
            if (i) sel += ",";
            sel += "{\"package\":\"" + json::escape(e.app.package) + "\",\"user\":" +
                   std::to_string(e.app.user) + ",\"pinnedExit\":\"" + json::escape(e.pinnedExit) + "\"}";
        }
        sel += "]";
        std::string r;
        r.reserve(512);
        r += "{\"ok\":true,\"rev\":" + std::to_string(s.core.rev);
        r += ",\"enabled\":" + boolStr(s.core.enabled);
        r += ",\"abroad\":" + boolStr(s.core.abroad);
        r += ",\"ipv6Auto\":" + boolStr(s.core.ipv6Auto);
        r += ",\"autoWifiCut\":" + boolStr(s.core.autoWifiCut);
        r += ",\"chinaDns\":\"" + json::escape(s.chinaDns) + "\"";
        r += ",\"trustDns\":\"" + json::escape(s.trustDns) + "\"";
        r += ",\"dnsGuard\":" + boolStr(s.dnsGuard);
        r += ",\"dnsGuardHost\":\"" + json::escape(s.dnsGuardHost) + "\"";
        r += ",\"trustedWifi\":" + trustedWifiJson(s);
        r += ",\"selected\":" + sel + "}";
        return r;
    }

    std::string opDiag() {
        const ConfigState s = store_.snapshot();
        const DataPlane::Stat ds = dp_.status();
        const char* mode = !s.core.enabled ? "off" : (s.core.abroad ? "bypass" : "on");
        std::string issues = "[";
        for (std::size_t i = 0; i < ds.issues.size(); ++i) {
            if (i) issues += ",";
            issues += "\"" + json::escape(ds.issues[i]) + "\"";
            if (issues.size() > 800) break;
        }
        issues += "]";
        std::string r = "{\"ok\":true,\"version\":\"" + std::string(kVersion) + "\"";
        r += ",\"mode\":\"" + std::string(mode) + "\"";
        r += ",\"configRev\":" + std::to_string(s.core.rev);
        r += ",\"applied\":" + boolStr(ds.applied);
        r += ",\"appliedRevision\":" + std::to_string(ds.applied ? ds.appliedRev : 0);
        r += ",\"observerHealthy\":" + boolStr(dp_.watcherAlive());
        r += ",\"localTable\":\"" + json::escape(ds.localTable) + "\"";
        r += ",\"vpnReady\":" + boolStr(ds.vpnReady);
        r += ",\"path\":\"" + json::escape(ds.pathKind) + "\"";
        r += ",\"dnsGuard\":" + dnsGuardJson();
        r += ",\"wifi\":" + wifiObjJson(ds.wifiConnected, ds.wifiSsid, ds.wifiGateway,
                                        ds.wifiIface, ds.wifiTrusted, s.core.autoWifiCut,
                                        ds.wifiVpnGateway);
        {
            const VpnCutController::Stat vcs = vpnCut_.status();
            r += ",\"link\":{\"leasePhase\":\"" + json::escape(vcs.leasePhase) +
                 "\",\"controlSupported\":" + boolStr(vcs.controlSupported) +
                 ",\"cutSsid\":\"" + json::escape(vcs.cutSsid) + "\"}";
        }
        r += ",\"rules\":{\"sel\":" + std::to_string(ds.selRules) +
             ",\"bypass\":" + std::to_string(ds.bypassRules) +
             ",\"v6sel\":" + std::to_string(ds.v6SelRules) +
             ",\"v6bypass\":" + std::to_string(ds.v6BypassRules) + "}";
        r += ",\"ipv6\":" + wifiV6ProofJson(ds);
        r += ",\"issues\":" + issues;
        r += ",\"note\":\"" + json::escape(ds.note) + "\"}";
        return r;
    }

    // ---------- 可信 WiFi（模块自有记录；仅持久化用户标记，不写系统 WiFi 配置） ----------
    std::string trustedWifiJson(const ConfigState& s) const {
        std::string o = "[";
        for (std::size_t i = 0; i < s.trustedWifi.size(); ++i) {
            if (i) o += ",";
            o += "{\"ssid\":\"" + json::escape(s.trustedWifi[i].ssid) +
                 "\",\"gateway\":\"" + json::escape(s.trustedWifi[i].gateway) +
                 "\",\"vpnGateway\":\"" + json::escape(s.trustedWifi[i].vpnGateway) + "\"}";
        }
        o += "]";
        return o;
    }

    std::string opWifiList() {
        const ConfigState s = store_.snapshot();
        const WifiObservation wo = probeWifi();
        const TrustedWifi* matched = wifiTrustedEntry(s.trustedWifi, wo);
        const bool trusted = (matched != nullptr);
        const std::string vgw = matched ? matched->vpnGateway : std::string();
        std::string r = "{\"ok\":true,\"wifi\":";
        r += wifiObjJson(wo.connected, wo.ssid, wo.gateway, wo.iface, trusted, s.core.autoWifiCut, vgw);
        r += ",\"trusted\":" + trustedWifiJson(s);
        r += ",\"note\":\"" + json::escape(wo.note) + "\"}";
        return r;
    }

    std::string opWifiMark(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId", "expectedRevision", "vpnGateway"}))
            return unknownKey(req, {"op", "opId", "expectedRevision", "vpnGateway"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t exp = static_cast<std::uint64_t>(expLL);
        std::string vpnGw;
        const json::Value* gv = nullptr;
        const bool hasVpnGw = getField(req, "vpnGateway", gv);
        if (hasVpnGw) {
            if (!gv->isString() || (!gv->str.empty() && !validIpv4Literal(gv->str)))
                return errJson("invalid_arg", "vpnGateway 须为合法 IPv4 地址（如 192.168.5.2）或空");
            vpnGw = gv->str;
        }
        const WifiObservation wo = probeWifi();
        if (!wo.connected || !validSsid(wo.ssid))
            return errJson("wifi_unavailable", "当前未连接 WiFi（或 SSID 不可见），无法标记可信 WiFi");
        return mutateAndReply(opid, line, exp, [&wo, hasVpnGw, &vpnGw](ConfigState& s) -> bool {
            if (!validSsid(wo.ssid)) return false;
            for (TrustedWifi& e : s.trustedWifi) {
                if (e.ssid == wo.ssid) {
                    e.gateway = wo.gateway;
                    if (hasVpnGw) e.vpnGateway = vpnGw;
                    return true;
                }
            }
            if (s.trustedWifi.size() >= 32) return false;
            s.trustedWifi.push_back(TrustedWifi{wo.ssid, wo.gateway, vpnGw});
            return true;
        });
    }

    std::string opWifiAdd(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId", "expectedRevision", "ssid", "gateway", "vpnGateway"}))
            return unknownKey(req, {"op", "opId", "expectedRevision", "ssid", "gateway", "vpnGateway"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t exp = static_cast<std::uint64_t>(expLL);
        const json::Value* sv = nullptr;
        if (!getField(req, "ssid", sv) || !sv->isString() || !validSsid(sv->str))
            return errJson("invalid_arg", "ssid 非法（1-128 字节，无控制字符）");
        const std::string ssid = sv->str;
        std::string mainGw;
        const json::Value* mgv = nullptr;
        const bool hasMainGw = getField(req, "gateway", mgv);
        if (hasMainGw) {
            if (!mgv->isString() || (!mgv->str.empty() && !validIpv4Literal(mgv->str)))
                return errJson("invalid_arg", "gateway 须为合法 IPv4 地址（如 192.168.5.1）或空");
            mainGw = mgv->str;
        }
        std::string vpnGw;
        const json::Value* vgv = nullptr;
        const bool hasVpnGw = getField(req, "vpnGateway", vgv);
        if (hasVpnGw) {
            if (!vgv->isString() || (!vgv->str.empty() && !validIpv4Literal(vgv->str)))
                return errJson("invalid_arg", "vpnGateway 须为合法 IPv4 地址（如 192.168.5.2）或空");
            vpnGw = vgv->str;
        }
        return mutateAndReply(opid, line, exp, [&ssid, hasMainGw, &mainGw, hasVpnGw, &vpnGw](ConfigState& s) -> bool {
            for (TrustedWifi& e : s.trustedWifi) {
                if (e.ssid == ssid) {
                    if (hasMainGw) e.gateway = mainGw;
                    if (hasVpnGw) e.vpnGateway = vpnGw;
                    return true;
                }
            }
            if (s.trustedWifi.size() >= 32) return false;
            s.trustedWifi.push_back(TrustedWifi{ssid, mainGw, vpnGw});
            return true;
        });
    }

    std::string opWifiSetGateway(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId", "index", "vpnGateway", "expectedRevision"}))
            return unknownKey(req, {"op", "opId", "index", "vpnGateway", "expectedRevision"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        long long idx = -1;
        if (!getIntField(req, "index", idx) || idx < 0 || idx >= 64)
            return errJson("invalid_arg", "index 须为 0-63 的整数");
        const json::Value* gv = nullptr;
        if (!getField(req, "vpnGateway", gv) || !gv->isString() ||
            (!gv->str.empty() && !validIpv4Literal(gv->str)))
            return errJson("invalid_arg", "vpnGateway 须为合法 IPv4 地址（如 192.168.5.2）或空");
        const std::string vpnGw = gv->str;
        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t exp = static_cast<std::uint64_t>(expLL);
        if (static_cast<std::size_t>(idx) >= store_.snapshot().trustedWifi.size())
            return errJson("invalid_arg", "可信 WiFi 索引超出范围");
        return mutateAndReply(opid, line, exp, [idx, &vpnGw](ConfigState& s) -> bool {
            if (static_cast<std::size_t>(idx) >= s.trustedWifi.size()) return false;
            s.trustedWifi[static_cast<std::size_t>(idx)].vpnGateway = vpnGw;
            return true;
        });
    }

    std::string opWifiUnmark(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId", "index", "expectedRevision"}))
            return unknownKey(req, {"op", "opId", "index", "expectedRevision"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        long long idx = -1;
        if (!getIntField(req, "index", idx) || idx < 0 || idx >= 64)
            return errJson("invalid_arg", "index 须为 0-63 的整数");
        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t exp = static_cast<std::uint64_t>(expLL);
        if (static_cast<std::size_t>(idx) >= store_.snapshot().trustedWifi.size())
            return errJson("invalid_arg", "可信 WiFi 索引超出范围");
        return mutateAndReply(opid, line, exp, [idx](ConfigState& s) -> bool {
            if (static_cast<std::size_t>(idx) >= s.trustedWifi.size()) return false;
            s.trustedWifi.erase(s.trustedWifi.begin() + static_cast<std::ptrdiff_t>(idx));
            return true;
        });
    }

    std::string opOperationGet(const std::string& id) {
        auto it = opCache_.find(id);
        if (it == opCache_.end())
            return "{\"ok\":true,\"found\":false,\"code\":\"unknown_opid\"}";
        return "{\"ok\":true,\"found\":true,\"result\":" + it->second.response + "}";
    }

    std::string opVpnRestore(const json::Value& req, const std::string& line) {
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        std::string code, msg;
        const bool ok = vpnCut_.restoreNow(code, msg);
        logLine("vpn.restore ok=" + std::string(ok ? "true" : "false") + " code=" + code);
        std::string resp;
        if (ok) {
            reapplyDataPlane();
            resp = okWith("\"code\":\"" + json::escape(code) + "\",\"note\":\"" + json::escape(msg) + "\"");
        } else {
            resp = "{\"ok\":false,\"code\":\"" + json::escape(code) + "\",\"op\":\"vpn.restore\",\"error\":\"" +
                   json::escape(msg) + "\"}";
        }
        cacheStore(opid, line, resp);
        return resp;
    }

    // ---------- 控制面操作日志环（仅本地控制面事件，非数据面/网络日志） ----------
    void logLine(const std::string& s) {
        const std::time_t t = std::time(nullptr);
        std::tm tmv{};
#if defined(_WIN32)
        localtime_s(&tmv, &t);
#else
        localtime_r(&t, &tmv);
#endif
        char tbuf[40];
        tbuf[0] = '\0';
        std::strftime(tbuf, sizeof(tbuf), "%m-%d %H:%M:%S", &tmv);
        std::string line = std::string(tbuf) + " " + s;
        std::lock_guard<std::mutex> lk(logMu_);
        logs_.emplace_back(std::move(line));
        while (logs_.size() > kLogsMax) logs_.pop_front();
    }

    std::string opLogs() {
        std::lock_guard<std::mutex> lk(logMu_);
        std::string r = "{\"ok\":true,\"lines\":[";
        bool first = true;
        for (const std::string& l : logs_) {
            if (!first) r += ",";
            first = false;
            r += "\"" + json::escape(l) + "\"";
        }
        r += "],\"count\":" + std::to_string(logs_.size()) + "}";
        return r;
    }

    std::string opLogsClear(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId"})) return unknownKey(req, {"op", "opId"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        std::string cached;
        if (cacheHit(pv->str, line, cached)) return cached;
        {
            std::lock_guard<std::mutex> lk(logMu_);
            logs_.clear();
        }
        std::string resp = okWith("\"code\":\"logs_cleared\"");
        cacheStore(pv->str, line, resp);
        return resp;
    }

    // ---------- 应用清单（只读：/data/system/packages.list × /data/user 多用户） ----------
    // 仅列出普通应用 UID 段（10000-19999）的包名与 user；身份/生效状态仍为 Unknown。
    // 不读取/不修改任何应用数据；不写任何规则。
    std::string opAppsList(const json::Value& req) {
        if (!onlyKeys(req, {"op", "offset", "limit"}))
            return unknownKey(req, {"op", "offset", "limit"});
        long long offsetArg = 0;
        long long limitArg = -1; // -1 = 不限制（向后兼容旧客户端：返回全量）
        const json::Value* pv = nullptr;
        if (getField(req, "offset", pv)) {
            if (!pv->isNumber() || pv->num < 0 || pv->num > 100000)
                return errJson("invalid_arg", "offset 须为 0-100000 的整数");
            offsetArg = pv->num;
        }
        if (getField(req, "limit", pv)) {
            if (!pv->isNumber() || pv->num < 1 || pv->num > 500)
                return errJson("invalid_arg", "limit 须为 1-500 的整数");
            limitArg = pv->num;
        }
        const std::string plist = sysRoot_ + "/data/system/packages.list";
        std::ifstream f(plist.c_str(), std::ios::binary);
        if (!f) return errJson("apps_unavailable", "无法读取 packages.list（应用清单不可用）");

        std::set<unsigned> users;
        users.insert(0);
        {
            std::error_code ec;
            std::filesystem::directory_iterator it(sysRoot_ + "/data/user", ec);
            const std::filesystem::directory_iterator end;
            while (!ec && it != end) {
                std::error_code ec2;
                if (it->is_directory(ec2) && !ec2) {
                    const std::string nm = it->path().filename().string();
                    bool digits = !nm.empty() && nm.size() <= 3;
                    for (char ch : nm) {
                        if (ch < '0' || ch > '9') { digits = false; break; }
                    }
                    if (digits) {
                        const unsigned long u = std::strtoul(nm.c_str(), nullptr, 10);
                        if (u <= 99) users.insert(static_cast<unsigned>(u));
                    }
                }
                it.increment(ec);
            }
        }

        struct Pkg { std::string name; unsigned appId; };
        std::vector<Pkg> pkgs;
        std::string ln;
        while (std::getline(f, ln)) {
            if (ln.empty()) continue;
            std::istringstream iss(ln);
            std::string name;
            long long uid = -1;
            if (!(iss >> name >> uid)) continue;
            if (!validToken(name, 1, 128)) continue;
            if (uid < 10000 || uid > 19999) continue; // 仅普通应用 UID（排除共享系统 UID）
            pkgs.push_back(Pkg{name, static_cast<unsigned>(uid)});
            if (pkgs.size() >= 1500) break;
        }
        if (pkgs.empty())
            return errJson("apps_unavailable", "packages.list 为空或格式不识别");

        const DataPlane::Stat ds = dp_.status();
        const ConfigState cs = store_.snapshot();
        std::set<std::pair<std::string, unsigned>> sel;
        for (const Selected& e : cs.core.selected)
            sel.insert({e.app.package, e.app.user});

        // 组装全部条目后按 offset/limit 切片（向后兼容：旧客户端不带参数 = 返回全量）
        struct Entry { std::string name; unsigned user; unsigned long long uid; bool sel; };
        std::vector<Entry> entries;
        entries.reserve(pkgs.size() * users.size());
        bool capped = (pkgs.size() >= 1500);
        for (unsigned u : users) {
            for (const Pkg& p : pkgs) {
                if (entries.size() >= 3000) { capped = true; break; }
                const unsigned long long uid =
                    static_cast<unsigned long long>(u) * 100000ULL +
                    static_cast<unsigned long long>(p.appId);
                if (uid > 0xFFFFFFFFULL) continue;
                entries.push_back(Entry{p.name, u, uid, sel.count({p.name, u}) > 0});
            }
        }
        const std::size_t total = entries.size();
        const std::size_t off = static_cast<std::size_t>(offsetArg) > total
                                    ? total
                                    : static_cast<std::size_t>(offsetArg);
        std::size_t lim = total - off;
        if (limitArg >= 0 && static_cast<std::size_t>(limitArg) < lim)
            lim = static_cast<std::size_t>(limitArg);
        const std::size_t end = off + lim;
        const bool hasMore = end < total;

        std::string r = "{\"ok\":true,\"source\":\"packages.list\",\"users\":[";
        bool first = true;
        for (unsigned u : users) {
            if (!first) r += ",";
            first = false;
            r += std::to_string(u);
        }
        r += "],\"offset\":" + std::to_string(off);
        r += ",\"limit\":" + std::to_string(limitArg >= 0 ? limitArg : -1);
        r += ",\"total\":" + std::to_string(total);
        r += ",\"hasMore\":" + std::string(hasMore ? "true" : "false");
        r += ",\"apps\":[";
        for (std::size_t i = off; i < end; ++i) {
            const Entry& e = entries[i];
            if (i > off) r += ",";
            r += "{\"package\":\"" + json::escape(e.name) + "\"";
            r += ",\"user\":" + std::to_string(e.user);
            r += ",\"uid\":" + std::to_string(e.uid);
            r += ",\"selected\":" + std::string(e.sel ? "true" : "false");
            r += ",\"desired\":" + std::string(e.sel ? "true" : "false");
            const char* appStatus = ds.applied ? (e.sel ? "Applied" : "Direct") : "Unknown";
            r += ",\"status\":\"" + std::string(appStatus) + "\"}";
        }
        r += "],\"truncated\":" + std::string((hasMore || capped) ? "true" : "false") + "}";
        return r;
    }

    // ---------- 备份 / 恢复预览 / 恢复（仅配置 JSON；不触碰系统/RC7 数据） ----------
    std::string backupDir() const {
        const std::string dir = std::filesystem::path(cfgPath_).parent_path().string();
        return dir + "/backup";
    }

    bool latestBackup(std::string& name) const {
        name.clear();
        std::error_code ec;
        std::filesystem::directory_iterator it(backupDir(), ec);
        if (ec) return false;
        const std::filesystem::directory_iterator end;
        std::string best;
        while (it != end) {
            std::error_code ec2;
            if (it->is_regular_file(ec2) && !ec2) {
                const std::string nm = it->path().filename().string();
                if (nm.rfind("config-", 0) == 0 && nm.size() > 12 &&
                    nm.compare(nm.size() - 5, 5, ".json") == 0 && nm > best)
                    best = nm;
            }
            it.increment(ec);
            if (ec) break;
        }
        if (best.empty()) return false;
        name = best;
        return true;
    }

    std::string readFileLimited(const std::string& path, std::string& err,
                                std::size_t maxBytes = 65536) const {
        std::ifstream f(path.c_str(), std::ios::binary);
        if (!f) { err = "cannot open"; return ""; }
        std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (f.bad()) { err = "read failed"; return ""; }
        if (data.size() > maxBytes) { err = "file too large"; return ""; }
        return data;
    }

    std::string opBackup(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId"})) return unknownKey(req, {"op", "opId"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;

        const std::string bdir = backupDir();
        std::error_code ec;
        std::filesystem::create_directories(bdir, ec);
        if (ec) return errJson("backup_failed", "无法创建备份目录");
        const ConfigState s = store_.snapshot();
        const std::string data = ConfigStore::serialize(s);
        const std::time_t t = std::time(nullptr);
        std::tm tmv{};
#if defined(_WIN32)
        localtime_s(&tmv, &t);
#else
        localtime_r(&t, &tmv);
#endif
        char ts[32];
        ts[0] = '\0';
        std::strftime(ts, sizeof(ts), "%Y%m%d-%H%M%S", &tmv);
        std::string fname = std::string("config-") + ts + ".json";
        for (int n = 2; n < 100; ++n) {
            std::error_code ec2;
            if (!std::filesystem::exists(bdir + "/" + fname, ec2)) break;
            fname = std::string("config-") + ts + "-" + std::to_string(n) + ".json";
        }
        const std::string fpath = bdir + "/" + fname;
        {
            std::ofstream o(fpath.c_str(), std::ios::binary | std::ios::trunc);
            if (!o) return errJson("backup_failed", "无法写入备份文件");
            o.write(data.data(), static_cast<std::streamsize>(data.size()));
            o.flush();
            if (!o.good()) return errJson("backup_failed", "备份写入失败");
        }
#if defined(__unix__) || defined(__ANDROID__) || defined(__APPLE__)
        (void)::chmod(fpath.c_str(), 0600);
#endif
        std::string rerr;
        const std::string rb = readFileLimited(fpath, rerr);
        ConfigState chk;
        if (rb.empty() || !ConfigStore::parseText(rb, chk, rerr) || !sameConfigContent(chk, s))
            return errJson("backup_failed", "备份回读校验失败");
        std::string resp = okWith("\"code\":\"backup_created\",\"file\":\"" +
                                  json::escape(fname) + "\",\"rev\":" +
                                  std::to_string(s.core.rev));
        cacheStore(opid, line, resp);
        return resp;
    }

    std::string opRestorePreview() {
        std::string name;
        if (!latestBackup(name)) return "{\"ok\":true,\"found\":false}";
        std::string rerr;
        const std::string data = readFileLimited(backupDir() + "/" + name, rerr);
        ConfigState bak;
        if (data.empty() || !ConfigStore::parseText(data, bak, rerr)) {
            return okWith("\"found\":true,\"file\":\"" + json::escape(name) +
                          "\",\"valid\":false,\"error\":\"" +
                          json::escape(rerr.empty() ? "读取失败" : rerr) + "\"");
        }
        const ConfigState cur = store_.snapshot();
        std::string r = okWith("\"found\":true,\"file\":\"" + json::escape(name) +
                               "\",\"valid\":true,\"rev\":" + std::to_string(bak.core.rev) +
                               ",\"enabled\":" + std::string(bak.core.enabled ? "true" : "false") +
                               ",\"selectedCount\":" + std::to_string(bak.core.selected.size()) +
                               ",\"differs\":" +
                               std::string(sameConfigContent(cur, bak) ? "false" : "true") +
                               ",\"currentRev\":" + std::to_string(cur.core.rev));
        return r;
    }

    std::string opRestore(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "opId", "expectedRevision"}))
            return unknownKey(req, {"op", "opId", "expectedRevision"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t exp = static_cast<std::uint64_t>(expLL);

        std::string name;
        if (!latestBackup(name)) return errJson("no_backup", "没有可用备份");
        std::string rerr;
        const std::string data = readFileLimited(backupDir() + "/" + name, rerr);
        ConfigState bak;
        if (data.empty() || !ConfigStore::parseText(data, bak, rerr))
            return errJson("backup_invalid", "备份文件损坏或不可读");
        const std::uint64_t cur = store_.revision();
        if (exp != cur) return staleRev(cur);
        MutateResult mr = store_.mutate(exp, [&bak](ConfigState& c) -> bool {
            c = bak;
            return true;
        });
        std::string resp;
        if (mr.code == MutateCode::Ok) {
            logLine("restore from " + name + " rev=" + std::to_string(mr.rev));
            reapplyDataPlane();
            const DataPlane::Stat dsr = dp_.status();
            resp = okWith("\"code\":\"restored\",\"from\":\"" + json::escape(name) +
                          "\",\"desiredRevision\":" + std::to_string(mr.rev) +
                          ",\"appliedRevision\":" + std::to_string(dsr.applied ? dsr.appliedRev : 0) +
                          ",\"applied\":" + boolStr(dsr.applied) +
                          ",\"note\":\"" + json::escape(dsr.note.empty() ? std::string("已恢复期望配置") : dsr.note) + "\"");
        } else if (mr.code == MutateCode::Conflict) {
            resp = staleRev(mr.currentRev);
        } else {
            resp = errJson("persist_failed", "恢复持久化失败，未修改内存状态");
        }
        if (mr.code != MutateCode::Conflict) cacheStore(opid, line, resp);
        return resp;
    }

    template <typename Fn>
    std::string mutateAndReply(const std::string& opid, const std::string& line,
                               std::uint64_t exp, Fn&& fn) {
        const ConfigState before = store_.snapshot();
        // 1) 预校验（不落盘）：判断合法性与是否无语义变化
        ConfigState cand = before;
        if (!fn(cand)) return errJson("invalid_arg", "配置校验未通过");
        // 2) CAS 冲突优先于 no_change 判定
        if (exp != before.core.rev) {
            logLine("stale_revision expected=" + std::to_string(exp) +
                    " current=" + std::to_string(before.core.rev));
            return staleRev(before.core.rev);
        }
        if (sameConfigContent(before, cand)) {
            std::string resp = okWith("\"code\":\"no_change\",\"desiredRevision\":" +
                                      std::to_string(before.core.rev) +
                                      ",\"appliedRevision\":0,\"applied\":false");
            cacheStore(opid, line, resp);
            return resp;
        }
        // 3) 锁内 CAS + 持久化提交
        MutateResult mr = store_.mutate(exp, fn);
        std::string resp;
        switch (mr.code) {
            case MutateCode::Ok: {
                logLine("config_updated rev=" + std::to_string(mr.rev));
                reapplyDataPlane();
                const DataPlane::Stat ds = dp_.status();
                resp = okWith("\"code\":\"config_updated\",\"desiredRevision\":" + std::to_string(mr.rev) +
                              ",\"appliedRevision\":" + std::to_string(ds.applied ? ds.appliedRev : 0) +
                              ",\"applied\":" + boolStr(ds.applied) +
                              ",\"dnsGuard\":" + dnsGuardJson() +
                              ",\"note\":\"" + json::escape(ds.applied
                                  ? std::string("期望配置已应用（按 UID 分流；见 status）")
                                  : (ds.note.empty() ? std::string("期望已保存；数据面未应用") : ds.note)) + "\"");
                break;
            }
            case MutateCode::Conflict:
                logLine("stale_revision expected=" + std::to_string(exp) +
                        " current=" + std::to_string(mr.currentRev));
                return staleRev(mr.currentRev);
            case MutateCode::Rejected:
                resp = errJson("invalid_arg", "配置校验未通过");
                break;
            case MutateCode::PersistFailed:
            default:
                logLine("persist_failed rev=" + std::to_string(before.core.rev));
                resp = errJson("persist_failed", "配置持久化失败，未生效（内存状态未修改）");
                break;
        }
        cacheStore(opid, line, resp);
        return resp;
    }

    std::string opConfigSet(const json::Value& req, const std::string& line) {
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;

        const json::Value* fv = nullptr;
        if (!getField(req, "field", fv) || !fv->isString())
            return errJson("invalid_request", "缺少字符串字段 field");
        const std::string field = fv->str;

        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t exp = static_cast<std::uint64_t>(expLL);

        if (field == "enabled" || field == "abroad" || field == "ipv6Auto" || field == "autoWifiCut") {
            if (!onlyKeys(req, {"op", "field", "value", "expectedRevision", "opId"}))
                return unknownKey(req, {"op", "field", "value", "expectedRevision", "opId"});
            const json::Value* vv = nullptr;
            if (!getField(req, "value", vv) || !vv->isBool())
                return errJson("invalid_arg", "value 须为布尔");
            const bool b = vv->b;
            return mutateAndReply(opid, line, exp, [field, b](ConfigState& s) -> bool {
                if (field == "enabled") s.core.enabled = b;
                else if (field == "abroad") s.core.abroad = b;
                else if (field == "ipv6Auto") s.core.ipv6Auto = b;
                else s.core.autoWifiCut = b;
                return true;
            });
        }
        if (field == "dns") {
            if (!onlyKeys(req, {"op", "field", "china", "trust", "ipv6Auto", "expectedRevision", "opId"}))
                return unknownKey(req, {"op", "field", "china", "trust", "ipv6Auto", "expectedRevision", "opId"});
            const json::Value* c = nullptr;
            const json::Value* t = nullptr;
            if (!getField(req, "china", c) || !c->isString() || !validDnsToken(c->str))
                return errJson("invalid_arg", "china 须为合法 DNS 端点");
            if (!getField(req, "trust", t) || !t->isString() || !validDnsToken(t->str))
                return errJson("invalid_arg", "trust 须为合法 DNS 端点");
            const json::Value* v6 = nullptr;
            const bool hasV6 = getField(req, "ipv6Auto", v6);
            if (hasV6 && !v6->isBool()) return errJson("invalid_arg", "ipv6Auto 须为布尔");
            const bool v6b = hasV6 ? v6->b : true;
            const std::string china = c->str;
            const std::string trust = t->str;
            return mutateAndReply(opid, line, exp, [china, trust, hasV6, v6b](ConfigState& s) -> bool {
                s.chinaDns = china;
                s.trustDns = trust;
                if (hasV6) s.core.ipv6Auto = v6b;
                return true;
            });
        }
        if (field == "dnsGuard") {
            if (!onlyKeys(req, {"op", "field", "value", "host", "expectedRevision", "opId"}))
                return unknownKey(req, {"op", "field", "value", "host", "expectedRevision", "opId"});
            const json::Value* vv = nullptr;
            if (!getField(req, "value", vv) || !vv->isBool())
                return errJson("invalid_arg", "value 须为布尔");
            const bool b = vv->b;
            const json::Value* hv = nullptr;
            const bool hasHost = getField(req, "host", hv);
            if (hasHost && (!hv->isString() || !validDotHost(hv->str)))
                return errJson("invalid_arg", "host 须为合法 DoT 主机名（如 dns.alidns.com）");
            const std::string host = hasHost ? hv->str : std::string();
            if (b) {
                const std::string h = hasHost ? host : store_.snapshot().dnsGuardHost;
                if (!validDotHost(h))
                    return errJson("invalid_arg", "启用 DNS 加密需要合法 DoT 主机名（如 dns.alidns.com）");
            }
            return mutateAndReply(opid, line, exp, [b, hasHost, host](ConfigState& s) -> bool {
                if (hasHost) s.dnsGuardHost = host;
                s.dnsGuard = b;
                return true;
            });
        }
        if (field == "selected") {
            if (!onlyKeys(req, {"op", "field", "value", "expectedRevision", "opId"}))
                return unknownKey(req, {"op", "field", "value", "expectedRevision", "opId"});
            const json::Value* vv = nullptr;
            if (!getField(req, "value", vv) || !vv->isArray())
                return errJson("invalid_arg", "value 须为数组");
            if (vv->arr.size() > 1024) return errJson("invalid_arg", "selected 超过 1024 项");
            std::vector<Selected> out;
            out.reserve(vv->arr.size());
            std::set<std::pair<std::string, unsigned>> seen;
            for (const json::Value& e : vv->arr) {
                Selected sel;
                if (e.isString()) {
                    if (!validToken(e.str, 1, 128))
                        return errJson("invalid_arg", "包名非法");
                    sel.app.package = e.str;
                    sel.app.user = 0;
                } else if (e.isObject()) {
                    for (const auto& kv : e.obj) {
                        if (kv.first != "package" && kv.first != "user" && kv.first != "pinnedExit")
                            return errJson("unknown_field", "selected 元素含未知字段: " + kv.first);
                    }
                    auto pk = e.obj.find("package");
                    if (pk == e.obj.end() || !pk->second.isString() ||
                        !validToken(pk->second.str, 1, 128))
                        return errJson("invalid_arg", "selected 元素缺少合法 package");
                    sel.app.package = pk->second.str;
                    auto us = e.obj.find("user");
                    if (us != e.obj.end()) {
                        if (!us->second.isNumber() || us->second.num < 0 || us->second.num > 99999)
                            return errJson("invalid_arg", "user 须为 0-99999");
                        sel.app.user = static_cast<std::uint32_t>(us->second.num);
                    } else {
                        sel.app.user = 0;
                    }
                    auto pe = e.obj.find("pinnedExit");
                    if (pe != e.obj.end()) {
                        if (!pe->second.isString() ||
                            (!pe->second.str.empty() && !validToken(pe->second.str, 1, 64)))
                            return errJson("invalid_arg", "pinnedExit 非法");
                        sel.pinnedExit = pe->second.str;
                    }
                } else {
                    return errJson("invalid_arg", "selected 元素须为字符串或对象");
                }
                if (!seen.insert({sel.app.package, sel.app.user}).second)
                    return errJson("invalid_arg", "selected 含重复应用（包名+用户）");
                out.push_back(std::move(sel));
            }
            return mutateAndReply(opid, line, exp, [out](ConfigState& s) -> bool {
                s.core.selected = out;
                return true;
            });
        }
        return errJson("unknown_field", "未知字段: " + field);
    }

    std::string opApply(const json::Value& req, const std::string& line) {
        if (!onlyKeys(req, {"op", "expectedRevision", "opId"}))
            return unknownKey(req, {"op", "expectedRevision", "opId"});
        const json::Value* pv = nullptr;
        if (!getField(req, "opId", pv) || !pv->isString() || !validOpId(pv->str))
            return errJson("invalid_opid", "opId 须为 8-64 位 [A-Za-z0-9_-]");
        const std::string opid = pv->str;
        std::string cached;
        if (cacheHit(opid, line, cached)) return cached;
        long long expLL = -1;
        if (!getIntField(req, "expectedRevision", expLL) || expLL < 0 ||
            expLL > ConfigStore::kMaxRevision)
            return errJson("invalid_request", "expectedRevision 缺失或非法");
        const std::uint64_t rev = store_.revision();
        if (static_cast<std::uint64_t>(expLL) != rev) return staleRev(rev);
        reapplyDataPlane();
        logLine("apply_requested rev=" + std::to_string(rev));
        const DataPlane::Stat ds = dp_.status();
        std::string resp = okWith("\"code\":\"apply_requested\",\"desiredRevision\":" + std::to_string(rev) +
                                  ",\"appliedRevision\":" + std::to_string(ds.applied ? ds.appliedRev : 0) +
                                  ",\"applied\":" + boolStr(ds.applied) +
                                  ",\"note\":\"" + json::escape(ds.note) + "\"");
        cacheStore(opid, line, resp);
        return resp;
    }

    ConfigStore store_;
    std::atomic<bool> stopping_{false};
    std::map<std::string, CacheEntry> opCache_;
    std::deque<std::string> opOrder_;
    std::string cfgPath_;
    std::string sysRoot_;
    static constexpr std::size_t kLogsMax = 200;
    std::deque<std::string> logs_;
    mutable std::mutex logMu_;
    std::mutex reapplyMu_;
    bool lastDpApplied_ = false;
    std::uint64_t lastDpRev_ = 0;
    std::string lastDpNote_;
    DataPlane dp_;
    VpnCutController vpnCut_;
};

} // namespace control
} // namespace pdm
