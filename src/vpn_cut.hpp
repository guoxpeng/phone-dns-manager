// vpn_cut.hpp — V3.2 安全内核 VPN (Tailscale/shellscaled) 自动切断与 lease 恢复
//
// 硬约束：
//   · 仅执行最小化命令 `/data/adb/ksu/bin/tailscale down` 与 `up`（绝不传 --exit-node/--reset 等修改节点配置参数）；
//   · 切断前先以 0600 + fsync 原子持久化 <root>/vpn_lease.json；
//   · 离开可信 WiFi / 关闭开关 / 模块关闭 / daemon 退出 / vpn.restore 时自动恢复并回读校验；
//   · 防抢控制：若 lease=Cut 期间用户手动拉起 Tailscale (Running)，则清除 lease 并暂停抢回；
//   · 非 Linux/Android 主机构建下编译为空实现（controlSupported=false），保证单元测试安全。
#pragma once

#include "json.hpp"
#include "platform_stub.hpp"

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <system_error>

#if defined(__linux__) || defined(__ANDROID__)
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#endif

namespace pdm {

class VpnCutController {
public:
    struct Stat {
        bool controlSupported = false;
        std::string leasePhase = "None";  // None | Cut | RestorePending
        std::string cutSsid;
        std::string lastBackendState;
        std::string note;
    };

    VpnCutController() = default;
    VpnCutController(const VpnCutController&) = delete;
    VpnCutController& operator=(const VpnCutController&) = delete;

    void init(const std::string& root) {
        std::lock_guard<std::mutex> lk(mu_);
        root_ = root;
        leasePath_ = root.empty() ? std::string() : (root + "/vpn_lease.json");
        phase_ = "None";
        cutSsid_.clear();
        exitHash_.clear();
        cutTs_ = 0;
        userManualOverride_ = false;
        lastNote_.clear();
#if defined(__linux__) || defined(__ANDROID__)
        supported_ = (::access(kTailscaleSock, F_OK) == 0 || ::access(kTailscaleBin, X_OK) == 0);
        loadLeaseLocked();
        if (phase_ != "None") {
            lastNote_ = "检测到未恢复的 VPN lease（phase=" + phase_ + "，ssid=" + cutSsid_ + "）";
        }
#else
        supported_ = false;
#endif
    }

    bool controlSupported() const {
        std::lock_guard<std::mutex> lk(mu_);
        return supported_;
    }

    Stat status() const {
        std::lock_guard<std::mutex> lk(mu_);
        Stat s;
        s.controlSupported = supported_;
        s.leasePhase = phase_;
        s.cutSsid = cutSsid_;
        s.lastBackendState = lastBackend_;
        s.note = lastNote_;
        return s;
    }

    // 根据当前状态执行切断或恢复；返回变更日志（无变更时返回空字符串）
    std::string sync(bool wantProtect, bool autoWifiCut, bool wifiTrusted, const std::string& ssid) {
        std::lock_guard<std::mutex> lk(mu_);
#if !(defined(__linux__) || defined(__ANDROID__))
        (void)wantProtect; (void)autoWifiCut; (void)wifiTrusted; (void)ssid;
        return "";
#else
        if (!supported_) return "";

        // 若上次处于 RestorePending，先检查用户是否已手动恢复 Tailscale，避免残留假告警
        if (phase_ == "RestorePending") {
            const std::string bs = probeBackendState();
            lastBackend_ = bs;
            if (bs == "Running") {
                clearLeaseLocked();
                lastNote_ = "检测到内核 VPN 已恢复 Running，已清除 RestorePending lease";
                return "vpn_cut lease cleared: backend already Running";
            }
        }

        const bool shouldCut = wantProtect && autoWifiCut && wifiTrusted;
        if (shouldCut) {
            if (phase_ == "Cut") {
                // 检查用户是否手动重新开启了 Tailscale：若已 Running，则让出控制权，不抢回！
                const std::string bs = probeBackendState();
                lastBackend_ = bs;
                if (bs == "Running") {
                    clearLeaseLocked();
                    userManualOverride_ = true;
                    lastNote_ = "检测到用户手动恢复内核 VPN，已暂停本次自动切断（离开可信 WiFi 后重置）";
                    return "vpn_cut yield: user manually restarted tailscale";
                }
                return "";
            }
            if (userManualOverride_) return "";
            if (phase_ == "RestorePending") return ""; // 等恢复完成或显式 restore

            const std::string bs = probeBackendState();
            lastBackend_ = bs;
            if (bs != "Running") {
                // 尚未 Running（如开机/手动停机）：不主动 cut，也不伪造 lease
                return "";
            }
            const std::string eh = probeExitNodeHash();
            phase_ = "Cut";
            cutSsid_ = ssid;
            exitHash_ = eh;
            cutTs_ = static_cast<long long>(std::time(nullptr));
            if (!saveLeaseLocked()) {
                phase_ = "None";
                cutSsid_.clear();
                exitHash_.clear();
                cutTs_ = 0;
                lastNote_ = "自动切断中止：无法持久化 vpn_lease.json";
                return "vpn_cut abort: lease persist failed";
            }
            const bool ok = patchWantRunning(false);
            const std::string after = waitBackendState({"Stopped", "NoState"}, 2500);
            lastBackend_ = after;
            if (ok && (after == "Stopped" || after == "NoState")) {
                lastNote_ = "已自动切断内核 VPN（可信 WiFi：" + ssid + "），离开或关闭时自动恢复";
                return "vpn_cut down ok ssid=" + ssid + " state=" + after;
            }
            // down 失败：回滚 lease（未确认切断）
            clearLeaseLocked();
            lastNote_ = "自动切断内核 VPN 失败（当前状态：" + after + "）";
            return "vpn_cut down failed state=" + after;
        }

        // 不再处于“需要切断”状态：离开可信 WiFi 后重置用户手动覆盖标志
        if (!wifiTrusted) userManualOverride_ = false;
        if (phase_ != "None") {
            return restoreLocked();
        }
        return "";
#endif
    }

    // 显式恢复（vpn.restore RPC / daemon shutdown）
    bool restoreNow(std::string& code, std::string& msg) {
        std::lock_guard<std::mutex> lk(mu_);
#if !(defined(__linux__) || defined(__ANDROID__))
        code = "unsupported";
        msg = "当前平台不支持内核 VPN 控制";
        return false;
#else
        if (!supported_) {
            code = "unsupported";
            msg = "未检测到 /data/adb/ksu/bin/tailscale";
            return false;
        }
        if (phase_ == "None") {
            code = "no_lease";
            msg = "当前没有由本模块切断的 VPN lease（无需恢复）";
            return false;
        }
        const std::string res = restoreLocked();
        if (phase_ == "None") {
            code = "vpn_restored";
            msg = lastNote_.empty() ? "已恢复内核 VPN" : lastNote_;
            return true;
        }
        code = "restore_failed";
        msg = lastNote_.empty() ? ("恢复失败：" + res) : lastNote_;
        return false;
#endif
    }

    void restoreIfOwned() {
        std::string code, msg;
        (void)restoreNow(code, msg);
    }

private:
#if defined(__linux__) || defined(__ANDROID__)
    static constexpr const char* kTailscaleBin = "/data/adb/ksu/bin/tailscale";
    static constexpr const char* kTailscaleSock = "/data/adb/shellscaled/run/tailscaled.sock";

    static std::string localApiRequest(const char* method, const char* path, const std::string& body) {
        int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return "";
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", kTailscaleSock);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            return "";
        }
        std::string req = std::string(method) + " " + path + " HTTP/1.1\r\n"
                          "Host: local-tailscaled.sock\r\n"
                          "Connection: close\r\n";
        if (!body.empty()) {
            req += "Content-Type: application/json\r\n"
                   "Content-Length: " + std::to_string(body.size()) + "\r\n";
        }
        req += "\r\n" + body;
        std::size_t off = 0;
        while (off < req.size()) {
            const ssize_t w = ::write(fd, req.data() + off, req.size() - off);
            if (w <= 0) { ::close(fd); return ""; }
            off += static_cast<std::size_t>(w);
        }
        std::string resp;
        char buf[2048];
        for (int tries = 0; tries < 64 && resp.size() < 262144; ++tries) {
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            const int pr = ::poll(&pfd, 1, 2000);
            if (pr <= 0) break;
            const ssize_t r = ::read(fd, buf, sizeof(buf));
            if (r <= 0) break;
            resp.append(buf, static_cast<std::size_t>(r));
        }
        ::close(fd);
        return resp;
    }
    static bool patchWantRunning(bool want) {
        const std::string body = std::string("{\"WantRunning\":") +
                                 (want ? "true" : "false") +
                                 ",\"WantRunningSet\":true}";
        const std::string resp = localApiRequest("PATCH", "/localapi/v0/prefs", body);
        return resp.find(" 200 OK") != std::string::npos ||
               resp.find(" 200 ") != std::string::npos;
    }
    static std::string extractJsonStringField(const std::string& text, const char* key) {
        const std::string needle = std::string("\"") + key + "\":";
        const std::size_t p = text.find(needle);
        if (p == std::string::npos) return "";
        std::size_t i = p + needle.size();
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n' || text[i] == '\r')) ++i;
        if (i >= text.size() || text[i] != '"') return "";
        ++i;
        std::string out;
        while (i < text.size() && text[i] != '"' && out.size() < 128) {
            out.push_back(text[i++]);
        }
        return out;
    }
    static std::string probeBackendState() {
        const std::string out = localApiRequest("GET", "/localapi/v0/status", "");
        const std::string s = extractJsonStringField(out, "BackendState");
        return s.empty() ? "Unknown" : s;
    }
    static std::string probeExitNodeHash() {
        const std::string out = localApiRequest("GET", "/localapi/v0/prefs", "");
        const std::string id = extractJsonStringField(out, "ExitNodeID");
        if (id.empty()) return "";
        std::uint64_t h = 14695981039346656037ULL;
        for (unsigned char ch : id) {
            h ^= ch;
            h *= 1099511628211ULL;
        }
        char buf[20];
        std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(h));
        return buf;
    }
    static std::string waitBackendState(std::initializer_list<const char*> targets, int maxMs) {
        int waited = 0;
        std::string last = "Unknown";
        while (waited <= maxMs) {
            last = probeBackendState();
            for (const char* t : targets) {
                if (last == t) return last;
            }
            if (waited >= maxMs) break;
            const struct timespec ts{0, 200 * 1000 * 1000};
            ::nanosleep(&ts, nullptr);
            waited += 200;
        }
        return last;
    }
    std::string restoreLocked() {
        // 直接经 LocalAPI PATCH WantRunning=true，绝不修改 ExitNodeID/RouteAll/CorpDNS 等任何原配置
        const bool ok = patchWantRunning(true);
        const std::string after = waitBackendState({"Running", "Starting"}, 3500);
        lastBackend_ = after;
        if (ok && (after == "Running" || after == "Starting")) {
            const std::string oldSsid = cutSsid_;
            clearLeaseLocked();
            lastNote_ = "已恢复内核 VPN（原可信 WiFi：" + oldSsid + "，状态：" + after + "）";
            return "vpn_cut up ok state=" + after;
        }
        phase_ = "RestorePending";
        (void)saveLeaseLocked();
        lastNote_ = "内核 VPN 自动恢复未确认（state=" + after + "），lease 已保留，请重试或手动恢复";
        return "vpn_cut up pending state=" + after;
    }
    bool saveLeaseLocked() {
        if (leasePath_.empty()) return false;
        const std::string data = "{\"phase\":\"" + json::escape(phase_) +
                                 "\",\"ssid\":\"" + json::escape(cutSsid_) +
                                 "\",\"exitHash\":\"" + json::escape(exitHash_) +
                                 "\",\"ts\":" + std::to_string(cutTs_) + "}\n";
        const std::string tmp = leasePath_ + ".tmp";
        {
            std::ofstream o(tmp.c_str(), std::ios::binary | std::ios::trunc);
            if (!o) return false;
            o.write(data.data(), static_cast<std::streamsize>(data.size()));
            o.flush();
            if (!o.good()) { o.close(); return false; }
        }
        {
            const int fd = ::open(tmp.c_str(), O_RDONLY);
            if (fd >= 0) { (void)::fsync(fd); ::close(fd); }
        }
        (void)::chmod(tmp.c_str(), 0600);
        std::error_code ec;
        std::filesystem::rename(tmp, leasePath_, ec);
        if (ec) {
            std::error_code ec2;
            std::filesystem::remove(leasePath_, ec2);
            std::filesystem::rename(tmp, leasePath_, ec);
            if (ec) {
                std::error_code ec3;
                std::filesystem::remove(tmp, ec3);
                return false;
            }
        }
        return true;
    }
    void clearLeaseLocked() {
        phase_ = "None";
        cutSsid_.clear();
        exitHash_.clear();
        cutTs_ = 0;
        if (!leasePath_.empty()) {
            std::error_code ec;
            std::filesystem::remove(leasePath_, ec);
        }
    }
    void loadLeaseLocked() {
        if (leasePath_.empty()) return;
        std::ifstream f(leasePath_.c_str(), std::ios::binary);
        if (!f) return;
        std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (data.empty() || data.size() > 4096) return;
        json::Value root;
        std::string jerr;
        if (!json::parse(data, root, jerr) || !root.isObject()) return;
        auto itP = root.obj.find("phase");
        if (itP == root.obj.end() || !itP->second.isString()) return;
        if (itP->second.str != "Cut" && itP->second.str != "RestorePending") return;
        phase_ = itP->second.str;
        auto itS = root.obj.find("ssid");
        if (itS != root.obj.end() && itS->second.isString()) cutSsid_ = itS->second.str;
        auto itH = root.obj.find("exitHash");
        if (itH != root.obj.end() && itH->second.isString()) exitHash_ = itH->second.str;
        auto itT = root.obj.find("ts");
        if (itT != root.obj.end() && itT->second.isNumber()) cutTs_ = itT->second.num;
    }
#endif

    mutable std::mutex mu_;
    std::string root_;
    std::string leasePath_;
    bool supported_ = false;
    std::string phase_ = "None";
    std::string cutSsid_;
    std::string exitHash_;
    long long cutTs_ = 0;
    bool userManualOverride_ = false;
    std::string lastBackend_;
    std::string lastNote_;
};

} // namespace pdm
