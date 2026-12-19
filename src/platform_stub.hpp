// platform_stub.hpp — V3.2 未验证平台适配器骨架 + 配置单一事实源（整改 P0-02）
//
// ⚠️ 本文件刻意不实现真实数据面。所有 Proof 保持 Unknown、所有能力返回
// Unsupported/拒绝。这样即使误装也不会产生"假装防漏"的假成功。
// 真机适配必须由具备设备证据的实现替换，并交回原核心作者审核。
// 本文件不修改任何 V3.2 核心安全策略源码。
#pragma once
#include "pdm/core.hpp"
#include "pdm/transaction.hpp"
#include "pdm/coordinator.hpp"
#include "pdm/vpn_link.hpp"
#include "json.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#if defined(__unix__) || defined(__ANDROID__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace pdm {

// ---------------------------------------------------------------------------
// 配置状态：ConfigStore 是唯一权威。CLI 写入、Observer 决策、status 展示
// 全部从这同一份状态（同一把锁、同一 revision）读取（整改 P0-02 / U2）。
// ---------------------------------------------------------------------------
struct TrustedWifi {
    std::string ssid;        // 1..128 字节，无控制字符（允许 UTF-8/空格）
    std::string gateway;     // 可选：标记时的 DHCP 默认网关（如 192.168.5.1）；空 = 只按 SSID 匹配
    std::string vpnGateway;  // 可选：旁路由 VPN 网关（如 192.168.5.2）；非空时已选 App 走专用表 9451 → 该网关
};

struct ConfigState {
    Config core;                // pdm::Config（rev/enabled/abroad/ipv6Auto/autoWifiCut/selected）
    std::string chinaDns;       // PDM 自有配置（数据面未实现，仅持久化保存）
    std::string trustDns;
    bool dnsGuard = false;      // 期望：启用系统 Private DNS(DoT) 加密解析
    std::string dnsGuardHost;   // DoT 主机名，如 dns.alidns.com
    std::vector<TrustedWifi> trustedWifi; // 用户标记的可信 WiFi（仅本模块记录，不等于安全证明）
};

enum class MutateCode { Ok, Conflict, Rejected, PersistFailed };

struct MutateResult {
    MutateCode code = MutateCode::Rejected;
    std::uint64_t rev = 0;         // Ok: 新版本；失败: 当前仍生效版本
    std::uint64_t currentRev = 0;  // 当前（提交后）版本
};

// 校验字符集：DNS 端点只允许 [A-Za-z0-9._:\[\]-]，长度 1..253
inline bool validDnsToken(const std::string& s) {
    if (s.empty() || s.size() > 253) return false;
    for (char ch : s) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == ':' ||
                        ch == '_' || ch == '-' || ch == '[' || ch == ']';
        if (!ok) return false;
    }
    return true;
}

// DoT 主机名（系统 Private DNS hostname 模式）：合法 FQDN，不接受端口/路径/IP。
// 规则：1..253 字节，至少两段，标签 1..63，字符 [A-Za-z0-9-]，标签首尾非 '-'，顶级段含字母。
inline bool validDotHost(const std::string& s) {
    if (s.size() < 3 || s.size() > 253) return false;
    bool hasDot = false;
    bool tldAlpha = false;
    std::size_t labelLen = 0;
    char prev = 0;
    for (const char ch : s) {
        if (ch == '.') {
            if (labelLen == 0 || labelLen > 63 || prev == '-') return false;
            hasDot = true;
            labelLen = 0;
            tldAlpha = false;
            prev = ch;
            continue;
        }
        const bool alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
        const bool digit = (ch >= '0' && ch <= '9');
        const bool dash = ch == '-';
        if (!alpha && !digit && !dash) return false;
        if (dash && labelLen == 0) return false;
        if (alpha) tldAlpha = true;
        ++labelLen;
        if (labelLen > 63) return false;
        prev = ch;
    }
    if (!hasDot || labelLen == 0 || prev == '-') return false;
    return tldAlpha;
}

// 严格 IPv4 字面量校验（用于旁路由 VPN 网关，如 192.168.5.2）
inline bool validIpv4Literal(const std::string& s) {
    if (s.size() < 7 || s.size() > 15) return false;
    int parts = 0;
    std::size_t i = 0;
    while (i < s.size()) {
        if (parts >= 4) return false;
        const std::size_t start = i;
        unsigned val = 0;
        while (i < s.size() && s[i] != '.') {
            if (s[i] < '0' || s[i] > '9') return false;
            val = val * 10u + static_cast<unsigned>(s[i] - '0');
            if (val > 255u) return false;
            ++i;
            if (i - start > 3) return false;
        }
        if (i == start) return false;
        if (i - start > 1 && s[start] == '0') return false; // 禁前导零
        ++parts;
        if (i < s.size()) {
            if (s[i] != '.') return false;
            ++i;
            if (i == s.size()) return false; // 禁尾点
        }
    }
    return parts == 4;
}

// SSID 校验：1..128 字节，禁止控制字符（C0 与 DEL）；允许中文/空格等可见字符
inline bool validSsid(const std::string& s) {
    if (s.empty() || s.size() > 128) return false;
    for (unsigned char ch : s) {
        if (ch < 0x20 || ch == 0x7f) return false;
    }
    return true;
}

// 包名/固定出口标识的字符校验（不做语义判断，仅协议字符白名单）
inline bool validToken(const std::string& s, std::size_t minLen, std::size_t maxLen) {
    if (s.size() < minLen || s.size() > maxLen) return false;
    for (char ch : s) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        if (!ok) return false;
    }
    return true;
}

inline bool sameConfigContent(const ConfigState& a, const ConfigState& b) {
    const Config& x = a.core;
    const Config& y = b.core;
    if (!(x.enabled == y.enabled && x.abroad == y.abroad && x.ipv6Auto == y.ipv6Auto &&
          x.autoWifiCut == y.autoWifiCut &&
          a.chinaDns == b.chinaDns && a.trustDns == b.trustDns &&
          a.dnsGuard == b.dnsGuard && a.dnsGuardHost == b.dnsGuardHost))
        return false;
    if (x.selected.size() != y.selected.size()) return false;
    for (std::size_t i = 0; i < x.selected.size(); ++i) {
        if (x.selected[i].app.package != y.selected[i].app.package ||
            x.selected[i].app.user != y.selected[i].app.user ||
            x.selected[i].pinnedExit != y.selected[i].pinnedExit)
            return false;
    }
    if (a.trustedWifi.size() != b.trustedWifi.size()) return false;
    for (std::size_t i = 0; i < a.trustedWifi.size(); ++i) {
        if (a.trustedWifi[i].ssid != b.trustedWifi[i].ssid ||
            a.trustedWifi[i].gateway != b.trustedWifi[i].gateway ||
            a.trustedWifi[i].vpnGateway != b.trustedWifi[i].vpnGateway)
            return false;
    }
    return true;
}

class ConfigStore {
public:
    static constexpr long long kMaxRevision = 9007199254740991LL; // 2^53-1，JS 安全整数

    ConfigStore() = default;
    ConfigStore(const ConfigStore&) = delete;
    ConfigStore& operator=(const ConfigStore&) = delete;

    // 启动加载。文件不存在→默认配置（全部关闭）；存在但损坏→返回 false（fail-closed，不静默重置）。
    bool load(const std::string& path, std::string& err) {
        std::lock_guard<std::mutex> lk(mu_);
        path_ = path;
        loaded_ = false;
        err.clear();
        std::error_code ec;
        const bool exists = std::filesystem::exists(path_, ec);
        if (ec) { err = "cannot stat config: " + ec.message(); return false; }
        if (!exists) {
            state_ = ConfigState{};
            loaded_ = true;
            return true;
        }
        std::ifstream f(path_.c_str(), std::ios::binary);
        if (!f) { err = "cannot open config"; return false; }
        std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (f.bad()) { err = "cannot read config"; return false; }
        if (data.size() > 65536) { err = "config too large"; return false; }
        ConfigState parsed;
        if (!parseState(data, parsed, err)) return false;
        state_ = parsed;
        loaded_ = true;
        return true;
    }

    ConfigState snapshot() const {
        std::lock_guard<std::mutex> lk(mu_);
        return state_;
    }

    std::uint64_t revision() const {
        std::lock_guard<std::mutex> lk(mu_);
        return state_.core.rev;
    }

    // CAS 写入：锁内校验 → 对副本修改（fn 返回 false = 校验拒绝）→ 持久化成功
    // 才提交 live state。任何失败都不留下部分修改（整改 P0-02）。
    template <typename Fn>
    MutateResult mutate(std::uint64_t expectedRevision, Fn&& fn) {
        std::lock_guard<std::mutex> lk(mu_);
        MutateResult r;
        r.currentRev = state_.core.rev;
        r.rev = state_.core.rev;
        if (state_.core.rev != expectedRevision) {
            r.code = MutateCode::Conflict;
            return r;
        }
        if (expectedRevision >= static_cast<std::uint64_t>(kMaxRevision)) {
            r.code = MutateCode::PersistFailed;
            return r;
        }
        ConfigState cand = state_;
        if (!fn(cand)) {
            r.code = MutateCode::Rejected;
            return r;
        }
        cand.core.rev = expectedRevision + 1;
        const std::string ser = serializeState(cand);
        if (!persist(ser)) {
            r.code = MutateCode::PersistFailed;
            return r;
        }
        state_ = std::move(cand);
        r.code = MutateCode::Ok;
        r.rev = state_.core.rev;
        r.currentRev = state_.core.rev;
        return r;
    }

    // 供控制面备份/恢复复用的序列化与解析入口（与 load/persist 同一实现与校验）
    static std::string serialize(const ConfigState& s) { return serializeState(s); }
    static bool parseText(const std::string& data, ConfigState& out, std::string& err) {
        return parseState(data, out, err);
    }

private:
    static std::string serializeState(const ConfigState& s) {
        std::string o;
        o.reserve(256 + s.core.selected.size() * 64);
        o += "{\"rev\":" + std::to_string(s.core.rev);
        o += ",\"enabled\":" + std::string(s.core.enabled ? "true" : "false");
        o += ",\"abroad\":" + std::string(s.core.abroad ? "true" : "false");
        o += ",\"ipv6Auto\":" + std::string(s.core.ipv6Auto ? "true" : "false");
        o += ",\"autoWifiCut\":" + std::string(s.core.autoWifiCut ? "true" : "false");
        o += ",\"chinaDns\":\"" + json::escape(s.chinaDns) + "\"";
        o += ",\"trustDns\":\"" + json::escape(s.trustDns) + "\"";
        o += ",\"dnsGuard\":" + std::string(s.dnsGuard ? "true" : "false");
        o += ",\"dnsGuardHost\":\"" + json::escape(s.dnsGuardHost) + "\"";
        o += ",\"trustedWifi\":[";
        for (std::size_t i = 0; i < s.trustedWifi.size(); ++i) {
            if (i) o += ",";
            o += "{\"ssid\":\"" + json::escape(s.trustedWifi[i].ssid) +
                 "\",\"gateway\":\"" + json::escape(s.trustedWifi[i].gateway) +
                 "\",\"vpnGateway\":\"" + json::escape(s.trustedWifi[i].vpnGateway) + "\"}";
        }
        o += "]";
        o += ",\"selected\":[";
        for (std::size_t i = 0; i < s.core.selected.size(); ++i) {
            const Selected& sel = s.core.selected[i];
            if (i) o += ",";
            o += "{\"package\":\"" + json::escape(sel.app.package) + "\"";
            o += ",\"user\":" + std::to_string(sel.app.user);
            o += ",\"pinnedExit\":\"" + json::escape(sel.pinnedExit) + "\"}";
        }
        o += "]}";
        return o;
    }

    static bool parseState(const std::string& data, ConfigState& out, std::string& err) {
        json::Value root;
        std::string jerr;
        json::Limits lim;
        lim.maxInput = 65536;
        lim.maxDepth = 8;
        lim.maxKeys = 32;
        lim.maxStr = 512;
        lim.maxArray = 2048;
        if (!json::parse(data, root, jerr, lim) || !root.isObject()) {
            err = "config parse error: " + jerr;
            return false;
        }
        auto get = [&](const char* k, const json::Value*& outVal) -> bool {
            auto it = root.obj.find(k);
            if (it == root.obj.end()) { err = std::string("config missing key: ") + k; return false; }
            outVal = &it->second;
            return true;
        };
        const json::Value* v = nullptr;
        if (!get("rev", v) || !v->isNumber() || v->num < 0 || v->num > kMaxRevision) { err = "bad rev"; return false; }
        out.core.rev = static_cast<std::uint64_t>(v->num);
        if (!get("enabled", v) || !v->isBool()) { err = "bad enabled"; return false; }
        out.core.enabled = v->b;
        if (!get("abroad", v) || !v->isBool()) { err = "bad abroad"; return false; }
        out.core.abroad = v->b;
        if (!get("ipv6Auto", v) || !v->isBool()) { err = "bad ipv6Auto"; return false; }
        out.core.ipv6Auto = v->b;
        if (!get("autoWifiCut", v) || !v->isBool()) { err = "bad autoWifiCut"; return false; }
        out.core.autoWifiCut = v->b;
        if (!get("chinaDns", v) || !v->isString() ||
            (!v->str.empty() && !validDnsToken(v->str))) { err = "bad chinaDns"; return false; }
        out.chinaDns = v->str;
        if (!get("trustDns", v) || !v->isString() ||
            (!v->str.empty() && !validDnsToken(v->str))) { err = "bad trustDns"; return false; }
        out.trustDns = v->str;
        // dnsGuard / dnsGuardHost 为后加字段：旧配置缺失时取默认（向后兼容）
        auto itG = root.obj.find("dnsGuard");
        if (itG != root.obj.end()) {
            if (!itG->second.isBool()) { err = "bad dnsGuard"; return false; }
            out.dnsGuard = itG->second.b;
        } else {
            out.dnsGuard = false;
        }
        auto itH = root.obj.find("dnsGuardHost");
        if (itH != root.obj.end()) {
            if (!itH->second.isString() ||
                (!itH->second.str.empty() && !validDotHost(itH->second.str))) {
                err = "bad dnsGuardHost";
                return false;
            }
            out.dnsGuardHost = itH->second.str;
        } else {
            out.dnsGuardHost.clear();
        }
        if (out.dnsGuard && !validDotHost(out.dnsGuardHost)) {
            err = "dnsGuard enabled without valid host";
            return false;
        }
        // trustedWifi 为后加字段：旧配置缺失时为空（向后兼容）
        out.trustedWifi.clear();
        {
            auto itW = root.obj.find("trustedWifi");
            if (itW != root.obj.end()) {
                if (!itW->second.isArray() || itW->second.arr.size() > 32) {
                    err = "bad trustedWifi";
                    return false;
                }
                for (const json::Value& w : itW->second.arr) {
                    if (!w.isObject()) { err = "bad trustedWifi entry"; return false; }
                    auto ss = w.obj.find("ssid");
                    if (ss == w.obj.end() || !ss->second.isString() || !validSsid(ss->second.str)) {
                        err = "bad trustedWifi ssid";
                        return false;
                    }
                    std::string g;
                    auto gw = w.obj.find("gateway");
                    if (gw != w.obj.end()) {
                        if (!gw->second.isString()) { err = "bad trustedWifi gateway"; return false; }
                        if (!gw->second.str.empty() && !validDnsToken(gw->second.str)) {
                            err = "bad trustedWifi gateway";
                            return false;
                        }
                        g = gw->second.str;
                    }
                    std::string vg;
                    auto vgw = w.obj.find("vpnGateway");
                    if (vgw != w.obj.end()) {
                        if (!vgw->second.isString()) { err = "bad trustedWifi vpnGateway"; return false; }
                        if (!vgw->second.str.empty() && !validIpv4Literal(vgw->second.str)) {
                            err = "bad trustedWifi vpnGateway";
                            return false;
                        }
                        vg = vgw->second.str;
                    }
                    out.trustedWifi.push_back(TrustedWifi{ss->second.str, g, vg});
                }
            }
        }
        if (!get("selected", v) || !v->isArray()) { err = "bad selected"; return false; }
        if (v->arr.size() > 1024) { err = "selected too large"; return false; }
        out.core.selected.clear();
        for (const json::Value& e : v->arr) {
            if (!e.isObject()) { err = "bad selected element"; return false; }
            auto pk = e.obj.find("package");
            auto us = e.obj.find("user");
            auto pe = e.obj.find("pinnedExit");
            if (pk == e.obj.end() || !pk->second.isString() || !validToken(pk->second.str, 1, 128)) {
                err = "bad selected package"; return false;
            }
            if (us == e.obj.end() || !us->second.isNumber() || us->second.num < 0 || us->second.num > 99999) {
                err = "bad selected user"; return false;
            }
            if (pe == e.obj.end() || !pe->second.isString()) { err = "bad selected pinnedExit"; return false; }
            if (!pe->second.str.empty() && !validToken(pe->second.str, 1, 64)) { err = "bad pinnedExit"; return false; }
            Selected sel;
            sel.app.package = pk->second.str;
            sel.app.user = static_cast<std::uint32_t>(us->second.num);
            sel.pinnedExit = pe->second.str;
            out.core.selected.push_back(std::move(sel));
        }
        return true;
    }

    // 原子落盘：写临时文件 → flush/fsync → rename 覆盖。
    bool persist(const std::string& data) {
        if (path_.empty()) return false;
        const std::string tmp = path_ + ".tmp";
        {
            std::ofstream o(tmp.c_str(), std::ios::binary | std::ios::trunc);
            if (!o) return false;
            o.write(data.data(), static_cast<std::streamsize>(data.size()));
            o.flush();
            if (!o.good()) { o.close(); return false; }
        }
#if defined(__unix__) || defined(__ANDROID__) || defined(__APPLE__)
        {
            int fd = ::open(tmp.c_str(), O_RDONLY);
            if (fd >= 0) {
                (void)::fsync(fd);
                ::close(fd);
            }
            // 文件权限 0600（忽略失败不阻塞）
            (void)::chmod(tmp.c_str(), 0600);
        }
#endif
        std::error_code ec;
        std::filesystem::rename(tmp, path_, ec);
        if (ec) {
            // POSIX rename 覆盖目标；如平台不支持覆盖则仅在目标存在时先移除再重试一次
            std::error_code ec2;
            std::filesystem::remove(path_, ec2);
            std::filesystem::rename(tmp, path_, ec);
            if (ec) { std::error_code ec3; std::filesystem::remove(tmp, ec3); return false; }
        }
        return true;
    }

    mutable std::mutex mu_;
    ConfigState state_{};
    std::string path_;
    bool loaded_ = false;
};

// 只读观察器：不做任何网络 I/O；Facts 全 Unknown，identities 不完整。
// 真实实现须用 netlink + Android Network/LinkProperties + packages.list 证据填充。
// 配置一律从同一个 ConfigStore 读取（不持有私有 config）。
class UnverifiedObserver final : public Observer {
public:
    explicit UnverifiedObserver(const ConfigStore& store) : store_(store) {}
    std::optional<Snapshot> observe(Mask dirty, const Current& current) override {
        (void)dirty;
        if (!current()) return std::nullopt;
        Snapshot s;
        s.config = store_.snapshot().core;             // ★ 单一事实源
        s.facts.epoch = Epoch{};                       // 无语义变化
        s.facts.identitySnapshotComplete = false;      // 关键：身份不完整
        s.facts.eventSourcesHealthy = false;           // 事件源未适配
        // cap / apps / direct / paths 全部保持各自默认的 Unknown
        return s;
    }

private:
    const ConfigStore& store_;
};

// 数据面后端：所有阶段拒绝，绝不写规则。核心会据此产出 Unsupported。
class UnverifiedBackend final : public Backend {
public:
    bool begin(const Plan&, const Plan&, const Delta&, bool, const Current&) override { return false; }
    bool restrict(const Plan&, const Plan&, const Delta&, const Current&) override { return false; }
    bool prepare(const Plan&, const Delta&, const Current&) override { return false; }
    bool verifyStaged(const Plan&, const Delta&, const Current&) override { return false; }
    bool activate(const Plan&, const Delta&, const Current&) override { return false; }
    bool verifyActive(const Plan&, const Current&) override { return false; }
    bool finalize(const Plan&, const Delta&, const Current&) override { return false; }
    bool releaseOwned(const Current&) override { return false; }
    void abortPreserving() noexcept override {}        // 什么都不做是安全的（未拥有对象）
    bool quarantine(const Plan&, const Plan&, const Current&) override { return false; }
};

// VPN 联动后端：控制能力不可证 -> 全部拒绝/不支持。
// 真实实现须证明 CAS + 用户意图归属 + prefs 指纹后才可启用。
class UnverifiedVpnLink final : public VpnLinkBackend {
public:
    std::optional<VpnLease> loadLease() override { return std::nullopt; }
    bool storeLease(const VpnLease&, const VpnLease&) override { return false; }
    bool suppressAndDrop(const VpnLease&, const Current&) override { return false; }
    LinkDelivery issue(LinkAction, const VpnLease&, const Current&) override {
        return LinkDelivery::NotSent;   // 绝不执行外部 up/down
    }
};

// 供 daemon 生成 unambiguous 状态说明
inline const char* capabilityNotice() {
    return "平台适配器未验证：所有 Proof=Unknown，数据面=Unsupported，"
           "VPN联动=不支持。本构建仅供审核，不构成防泄漏版本。";
}

} // namespace pdm
