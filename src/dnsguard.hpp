// dnsguard.hpp — V3.2 真实 DNS 防泄露 v0.1（系统 Private DNS / DoT 管理）
//
// 背景（真机实测 2026-12-19）：
//   Android 16 的 DNS 由 netd 统一代理解析，`iptables -t nat OUTPUT` 按 uid owner
//   或全局重定向 UDP/53 均不命中应用解析请求 → 无法用 iptables 做“按 App DNS 接管”。
//   可行且标准的做法：使用系统 Private DNS（DNS-over-TLS）。
//
// 本组件职责（仅 Android/Linux 生效；主机单测为空实现）：
//   · 配置期望：ConfigState.dnsGuard && validDotHost(dnsGuardHost)，且模块处于保护模式
//     （enabled && !abroad）时才应用；否则还原系统原设置；
//   · 首次应用前读取并持久化系统原值（private_dns_mode / private_dns_specifier）到
//     <专属根>/dnsguard.state.json（0600，原子写）；
//   · 应用：`settings put global private_dns_specifier <host>` → `settings put global
//     private_dns_mode hostname`，随后回读两项设置，完全一致才置 active/verified=true；
//     回读不一致则立刻还原原设置（fail-closed）；
//   · 关闭 / abroad / 模块关闭 / daemon 退出（shutdown op 或 SIGTERM）：还原原设置并清理
//     状态文件（只触碰上面两个 global 设置，不改其他系统项/模块/路由）。
#pragma once

#include "json.hpp"
#include "platform_stub.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <system_error>

#if defined(__linux__) || defined(__ANDROID__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace pdm {

class DnsGuard {
public:
    struct Stat {
        bool desired = false;          // 期望启用（配置 + 模块保护模式 + 合法主机名）
        bool active = false;           // 已应用且回读校验通过
        bool verified = false;         // 回读校验通过
        std::string host;              // 生效主机名（未生效时为期望主机名）
        std::string systemMode;        // 系统当前 private_dns_mode
        std::string systemSpecifier;   // 系统当前 private_dns_specifier
        std::string note;              // 人类可读说明
    };

    DnsGuard() = default;
    DnsGuard(const DnsGuard&) = delete;
    DnsGuard& operator=(const DnsGuard&) = delete;
    ~DnsGuard() { shutdown(); }

    // root: 本模块专属根目录（存在才写状态文件）。不触碰系统设置。
    bool init(const std::string& root, std::string& err) {
        std::lock_guard<std::mutex> lk(mu_);
        root_ = root;
        statePath_ = root.empty() ? std::string() : (root + "/dnsguard.state.json");
        err.clear();
        origSaved_ = false;
        origMode_.clear();
        origSpec_.clear();
        active_ = false;
        verified_ = false;
        appliedHost_.clear();
        desired_ = false;
        desiredHost_.clear();
        down_ = false;
        sysMode_.clear();
        sysSpec_.clear();
#if defined(__linux__) || defined(__ANDROID__)
        sysReadOnce_ = false;
#endif
        lastNote_ = "DNS 加密未启用（使用系统默认 DNS）";
#if defined(__linux__) || defined(__ANDROID__)
        std::string lerr;
        loadStateLocked(lerr);
        if (!lerr.empty()) {
            lastNote_ = "dnsguard 状态文件不可用（" + lerr + "），下次启用将重新记录原设置";
        }
        readSystemLocked();
#endif
        return true;
    }

    Stat status() const {
        std::lock_guard<std::mutex> lk(mu_);
        Stat s;
        s.desired = desired_;
        s.active = active_;
        s.verified = verified_;
        s.host = active_ ? appliedHost_ : desiredHost_;
        s.systemMode = sysMode_;
        s.systemSpecifier = sysSpec_;
        s.note = lastNote_;
        return s;
    }

    // 幂等应用/还原；可由网络事件线程与 RPC 线程并发调用（内部串行）
    void apply(const ConfigState& st) {
        std::lock_guard<std::mutex> lk(mu_);
        if (down_) return;
        const bool want = st.dnsGuard && validDotHost(st.dnsGuardHost);
        const bool desired = st.core.enabled && !st.core.abroad && want;
        desired_ = desired;
        desiredHost_ = st.dnsGuardHost;

#if !(defined(__linux__) || defined(__ANDROID__))
        // 主机模拟：不触碰系统设置
        active_ = false;
        verified_ = false;
        sysMode_.clear();
        sysSpec_.clear();
        lastNote_ = desired ? "host simulation: system Private DNS not applied"
                            : "DNS 加密未启用（使用系统默认 DNS）";
        return;
#else
        if (!desired) {
            if (active_ || origSaved_) {
                restoreLocked();
                readSystemLocked();
            } else if (!sysReadOnce_) {
                readSystemLocked();
            }
            active_ = false;
            verified_ = false;
            appliedHost_.clear();
            if (st.dnsGuard && st.core.enabled && !st.core.abroad && !want)
                lastNote_ = "DNS 加密未生效：DoT 主机名无效";
            else if (st.dnsGuard && (!st.core.enabled || st.core.abroad))
                lastNote_ = "DNS 加密待机：模块未处于保护模式，已还原系统原设置";
            else
                lastNote_ = "DNS 加密未启用（使用系统默认 DNS）";
            return;
        }
        // 已是期望状态且校验通过时跳过重复 settings put（避免每次网络切换重复触发 Java 命令与 DoT 震荡）
        if (active_ && verified_ && appliedHost_ == st.dnsGuardHost) {
            return;
        }
        readSystemLocked();
        if (!origSaved_) {
            origMode_ = safeSettingValue(sysMode_) && !sysMode_.empty() ? sysMode_ : "opportunistic";
            origSpec_ = safeSettingValue(sysSpec_) ? sysSpec_ : "";
            origSaved_ = true;
            saveStateLocked();
        }
        const bool wrote = putSetting("private_dns_specifier", st.dnsGuardHost) &&
                           putSetting("private_dns_mode", "hostname");
        readSystemLocked();
        verified_ = wrote && sysMode_ == "hostname" && sysSpec_ == st.dnsGuardHost;
        if (verified_) {
            active_ = true;
            appliedHost_ = st.dnsGuardHost;
            lastNote_ = "DNS 加密已生效：系统 Private DNS(DoT) → " + st.dnsGuardHost;
        } else {
            const bool restored = restoreLocked();
            readSystemLocked();
            active_ = false;
            appliedHost_.clear();
            lastNote_ = restored
                            ? "DNS 加密应用失败（settings 回读不一致），已还原系统原设置"
                            : "DNS 加密应用失败，系统设置还原待重试（原始值记录已保留）";
        }
#endif
    }

    // daemon 退出时还原系统原设置（绝不把设备留在被改过的 DNS 设置上）
    void shutdown() {
        std::lock_guard<std::mutex> lk(mu_);
        if (down_) return;
        down_ = true;
#if defined(__linux__) || defined(__ANDROID__)
        if (active_ || origSaved_) {
            restoreLocked();
            readSystemLocked();
        }
        lastNote_ = "dnsguard shutdown; system settings restored";
#else
        active_ = false;
        verified_ = false;
#endif
    }

private:
#if defined(__linux__) || defined(__ANDROID__)
    static std::string trimVal(std::string s) {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t'))
            s.pop_back();
        std::size_t i = 0;
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        if (i) s.erase(0, i);
        if (s == "null") s.clear();
        return s;
    }
    static bool safeSettingValue(const std::string& v) {
        if (v.size() > 253) return false;
        for (const char ch : v) {
            const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                            (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == ':' ||
                            ch == '-';
            if (!ok) return false;
        }
        return true;
    }
    static std::string settingsBin() {
        if (::access("/system/bin/settings", X_OK) == 0) return "/system/bin/settings";
        return "settings";
    }
    static std::string capture(const std::string& cmd) {
        std::string out;
        FILE* p = ::popen(cmd.c_str(), "r");
        if (!p) return out;
        char buf[512];
        std::size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), p)) > 0 && out.size() < 4096) out.append(buf, n);
        (void)::pclose(p);
        return out;
    }
    static bool runOk(const std::string& cmd) {
        FILE* p = ::popen(cmd.c_str(), "r");
        if (!p) return false;
        char buf[128];
        while (std::fread(buf, 1, sizeof(buf), p) > 0) {}
        const int rc = ::pclose(p);
        return rc == 0;
    }
    void readSystemLocked() {
        sysMode_ = trimVal(capture(settingsBin() + " get global private_dns_mode 2>/dev/null"));
        sysSpec_ = trimVal(capture(settingsBin() + " get global private_dns_specifier 2>/dev/null"));
        sysReadOnce_ = true;
    }
    static bool putSetting(const char* key, const std::string& val) {
        if (!safeSettingValue(val)) return false;
        return runOk(settingsBin() + " put global " + key + " '" + val + "' 2>/dev/null");
    }
    static bool delSetting(const char* key) {
        return runOk(settingsBin() + " delete global " + key + " 2>/dev/null");
    }
    void saveStateLocked() {
        if (statePath_.empty()) return;
        const std::string data = std::string("{\"origSaved\":") + (origSaved_ ? "true" : "false") +
                                 ",\"origMode\":\"" + json::escape(origMode_) +
                                 "\",\"origSpecifier\":\"" + json::escape(origSpec_) + "\"}\n";
        const std::string tmp = statePath_ + ".tmp";
        {
            std::ofstream o(tmp.c_str(), std::ios::binary | std::ios::trunc);
            if (!o) return;
            o.write(data.data(), static_cast<std::streamsize>(data.size()));
            o.flush();
            if (!o.good()) { o.close(); return; }
        }
        {
            const int fd = ::open(tmp.c_str(), O_RDONLY);
            if (fd >= 0) { (void)::fsync(fd); ::close(fd); }
        }
        (void)::chmod(tmp.c_str(), 0600);
        std::error_code ec;
        std::filesystem::rename(tmp, statePath_, ec);
        if (ec) {
            std::error_code ec2;
            std::filesystem::remove(statePath_, ec2);
            std::filesystem::rename(tmp, statePath_, ec);
            if (ec) {
                std::error_code ec3;
                std::filesystem::remove(tmp, ec3);
            }
        }
    }
    void loadStateLocked(std::string& err) {
        if (statePath_.empty()) return;
        std::ifstream f(statePath_.c_str(), std::ios::binary);
        if (!f) return; // 文件不存在 = 首次
        std::string data;
        {
            char buf[1024];
            while (f.read(buf, sizeof(buf)) || f.gcount() > 0) {
                data.append(buf, static_cast<std::size_t>(f.gcount()));
                if (data.size() > 4096) break;
            }
        }
        if (data.empty() || data.size() > 4096) { err = "state too large"; return; }
        json::Value root;
        std::string jerr;
        json::Limits lim;
        lim.maxInput = 4096;
        lim.maxDepth = 4;
        lim.maxKeys = 8;
        lim.maxStr = 300;
        if (!json::parse(data, root, jerr, lim) || !root.isObject()) {
            err = "parse: " + jerr;
            return;
        }
        auto itS = root.obj.find("origSaved");
        auto itM = root.obj.find("origMode");
        auto itP = root.obj.find("origSpecifier");
        if (itS == root.obj.end() || !itS->second.isBool() || itM == root.obj.end() ||
            !itM->second.isString() || itP == root.obj.end() || !itP->second.isString()) {
            err = "missing fields";
            return;
        }
        if (!safeSettingValue(itM->second.str) || !safeSettingValue(itP->second.str)) {
            err = "unsafe original values";
            return;
        }
        origSaved_ = itS->second.b;
        origMode_ = itM->second.str;
        origSpec_ = itP->second.str;
    }
    // 还原系统原设置；只有回读校验通过（确认还原成功）才清除原始值记录。
    // 还原失败（如开机早期 settings 服务未就绪）时保留状态文件，下次重试，避免把
    // 已被覆盖的值误记为“原值”。
    bool restoreLocked() {
        const std::string wantMode = origMode_.empty() ? std::string("opportunistic") : origMode_;
        const bool wroteSpec = origSpec_.empty() ? delSetting("private_dns_specifier")
                                                 : putSetting("private_dns_specifier", origSpec_);
        const bool wroteMode = putSetting("private_dns_mode", wantMode);
        const std::string m = trimVal(capture(settingsBin() + " get global private_dns_mode 2>/dev/null"));
        const std::string sp = trimVal(capture(settingsBin() + " get global private_dns_specifier 2>/dev/null"));
        const bool restored = wroteSpec && wroteMode && m == wantMode && sp == origSpec_;
        active_ = false;
        verified_ = false;
        if (restored) {
            origSaved_ = false;
            if (!statePath_.empty()) {
                std::error_code ec;
                std::filesystem::remove(statePath_, ec);
            }
        }
        return restored;
    }
#endif

    mutable std::mutex mu_;
    std::string root_;
    std::string statePath_;
    bool origSaved_ = false;
    std::string origMode_;
    std::string origSpec_;
    bool active_ = false;
    bool verified_ = false;
    bool desired_ = false;
    bool down_ = false;
    std::string desiredHost_;
    std::string appliedHost_;
    std::string sysMode_;
    std::string sysSpec_;
    std::string lastNote_;
#if defined(__linux__) || defined(__ANDROID__)
    bool sysReadOnce_ = false;
#endif
};

} // namespace pdm
