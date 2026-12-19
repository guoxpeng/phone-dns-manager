// dataplane.hpp — V3.2 真实数据面 v0.1（按 UID 分流路由 + 网络事件自动重建）
//
// 实现内容（仅 Android/Linux 生效；其他平台编译为空实现用于主机单测）：
//   · 解析 /data/system/packages.list + /data/user/<n> 得 包→appId 与用户列表；
//   · 选中应用 uid：`ip rule add pref 9450 uidrange U-U lookup 52`（Tailscale VPN 表）；
//   · 其它应用 uid：`ip rule add pref 9460 uidrange U-U lookup <活动本地网络表>`
//     （活动本地网络由 dumpsys connectivity 的 Active default network → InterfaceName 解析，
//       如 wlan0 / rmnet_data3；仅本地直连，不匹配 Tailscale 的全局规则 13001）；
//   · 批量写入用 `ip -force -batch -`（一次 fork 完成 ~1000 条），应用前先按 pref 读取现有
//     数量并清理（含崩溃残留），应用后回读 `ip rule show` 计数校验，作为 applied/Verified 凭据；
//   · 变更触发：配置变更/apply/restore 后同步重建；rtnetlink 路由/链路/地址事件（去抖 ~0.7s）
//     触发重建（WiFi↔移动网络切换后本地表自动跟随）；无定时轮询；
//   · 关闭/退出：移除本模块 pref 9450/9460 全部规则（不改其他表/链/外部 VPN）。
//
// 明确未做：DNS 接管（Android netd 统一代理解析，按 UID 的 iptables 重定向实测无效，
//   见 docs/RESULTS.md 证据）；IPv6 分流规则（Tailscale 默认规则照常作用于 v6）。
// 安全性：所有 ip 命令仅增删本模块自有 pref 的规则；失败 fail-closed（applied=false 并清理）。
#pragma once

#include "platform_stub.hpp"
#include "wifi.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__) || defined(__ANDROID__)
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

namespace pdm {

class DataPlane {
public:
    struct Stat {
        bool applied = false;
        std::uint64_t appliedRev = 0;
        std::string pathKind = "Unknown";
        std::string localTable;
        bool vpnReady = false;
        std::string note;
        std::vector<std::string> issues;
        // WiFi 只读观察（apply 时刷新；无事件时不额外探测）
        bool wifiConnected = false;
        std::string wifiSsid;
        std::string wifiGateway;
        std::string wifiIface;
        bool wifiTrusted = false;
        std::string wifiVpnGateway;   // 命中的可信 WiFi 旁路由 VPN 网关（如 192.168.5.2）
        // 规则回读计数与 IPv6 分流结果
        int selRules = 0;
        int bypassRules = 0;
        int v6SelRules = 0;
        int v6BypassRules = 0;
        bool ipv6Protected = false;   // 选中应用 IPv6 → 表 52 规则已回读校验
        bool ipv6Direct = false;      // 未选应用 IPv6 → 本地表规则已回读校验
    };

    DataPlane() = default;
    DataPlane(const DataPlane&) = delete;
    DataPlane& operator=(const DataPlane&) = delete;
    ~DataPlane() { shutdown(); }

    void setReapply(std::function<void()> fn) {
        std::lock_guard<std::mutex> lk(cbMu_);
        reapply_ = std::move(fn);
    }

    Stat status() const {
        std::lock_guard<std::mutex> lk(mu_);
        return stat_;
    }

    bool watcherAlive() const { return watcherAlive_.load(); }
    bool needsRetry() const { return needsRetry_.load(); }

#if defined(__linux__) || defined(__ANDROID__)
    void startWatcher() {
        if (watcherStarted_.exchange(true)) return;
        if (::pipe(wake_) != 0) { wake_[0] = wake_[1] = -1; watcherStarted_.store(false); return; }
        for (int i = 0; i < 2; ++i) {
            ::fcntl(wake_[i], F_SETFD, FD_CLOEXEC);
            ::fcntl(wake_[i], F_SETFL, O_NONBLOCK);
        }
        stop_.store(false);
        watcher_ = std::thread([this] { watchLoop(); });
    }
#else
    void startWatcher() {}
#endif

    void shutdown() {
        if (down_.exchange(true)) return;
#if defined(__linux__) || defined(__ANDROID__)
        stop_.store(true);
        if (wake_[1] >= 0) {
            const char b = 1;
            const ssize_t r = ::write(wake_[1], &b, 1);
            (void)r;
        }
        if (watcher_.joinable()) watcher_.join();
        watcherAlive_.store(false);
        if (wake_[0] >= 0) { ::close(wake_[0]); wake_[0] = -1; }
        if (wake_[1] >= 0) { ::close(wake_[1]); wake_[1] = -1; }
#endif
        std::lock_guard<std::mutex> lk(mu_);
        Stat keep = stat_;
#if defined(__linux__) || defined(__ANDROID__)
        cleanupRulesLocked();
#endif
        stat_ = Stat{};
        stat_.appliedRev = keep.appliedRev;
        stat_.note = "data plane shutdown; rules removed";
        lastKey_.clear();
    }

    // 按配置计算并应用分流（幂等；可并发调用，内部串行）
    void apply(const ConfigState& st, const std::string& sysRoot) {
#if !(defined(__linux__) || defined(__ANDROID__))
        (void)sysRoot;
        std::lock_guard<std::mutex> lk(mu_);
        Stat ns;
        ns.applied = false;
        ns.appliedRev = st.core.rev;
        ns.pathKind = "Unknown";
        ns.note = "host simulation (no kernel data plane on this platform)";
        stat_ = ns;
#else
        std::lock_guard<std::mutex> lk(mu_);
        Stat ns;
        ns.appliedRev = st.core.rev;
        ns.issues.clear();
        {
            const WifiObservation wo = probeWifi();
            ns.wifiConnected = wo.connected;
            ns.wifiSsid = wo.ssid;
            ns.wifiGateway = wo.gateway;
            ns.wifiIface = wo.iface;
            const TrustedWifi* matched = wifiTrustedEntry(st.trustedWifi, wo);
            ns.wifiTrusted = (matched != nullptr);
            if (matched && !matched->vpnGateway.empty() && validIpv4Literal(matched->vpnGateway)) {
                ns.wifiVpnGateway = matched->vpnGateway;
            }
        }

        // 1) 读包表与用户（按 packages.list mtime+size 缓存，加速 WiFi↔流量切换）
        loadPackagesCached(sysRoot);
        const std::map<std::string, unsigned>& pkg2id = pkg2idCache_;
        const std::set<unsigned>& users = usersCache_;

        // 2) 选中 uid
        const bool wantProtect = st.core.enabled && !st.core.abroad;
        std::set<unsigned long long> sel;
        for (const Selected& s : st.core.selected) {
            auto it = pkg2id.find(s.app.package);
            if (it == pkg2id.end()) {
                ns.issues.push_back("selected package not in packages.list: " + s.app.package);
                continue;
            }
            const unsigned long long uid =
                static_cast<unsigned long long>(s.app.user) * 100000ULL + it->second;
            if (uid > 0xFFFFFFFFULL) {
                ns.issues.push_back("uid out of range: " + s.app.package);
                continue;
            }
            sel.insert(uid);
        }

        // 3) 本地活动网络表 + VPN 就绪
        const std::string ipb = ipBin();
        ns.localTable = detectLocalTable(ipb);
        bool vpnReady = false;
        {
            const std::string r = captureCmd(ipb + " -4 route show table 52 2>/dev/null | grep -m1 '^default'");
            if (r.find("dev tailscale0") != std::string::npos) vpnReady = true;
        }
        ns.vpnReady = vpnReady;
        bool localReady = false;
        if (!ns.localTable.empty()) {
            const std::string r = captureCmd(ipb + " -4 route show table " + ns.localTable +
                                             " 2>/dev/null | grep -m1 '^default'");
            if (!r.empty()) localReady = true;
        }
        // IPv6 就绪：VPN 表 52 有 v6 默认；本地表是否有 v6 默认决定能否镜像分流未选应用
        bool v6VpnReady = false;
        {
            const std::string r6 = captureCmd(ipb + " -6 route show table 52 2>/dev/null | grep -m1 '^default'");
            if (r6.find("dev tailscale0") != std::string::npos) v6VpnReady = true;
        }
        bool localV6 = false;
        if (!ns.localTable.empty()) {
            const std::string r6 = captureCmd(ipb + " -6 route show table " + ns.localTable +
                                              " 2>/dev/null | grep -m1 '^default'");
            if (!r6.empty()) localV6 = true;
        }

        auto finish = [&](void) -> void {
            stat_ = ns;
        };

        if (!wantProtect) {
            cleanupRulesLocked();
            lastKey_.clear();
            needsRetry_.store(false);
            ns.applied = false;
            ns.pathKind = "Off";
            ns.note = "未启用或处于直通模式：已清理本模块分流规则";
            finish();
            return;
        }
        if (sel.empty()) {
            cleanupRulesLocked();
            lastKey_.clear();
            needsRetry_.store(false);
            ns.applied = false;
            ns.pathKind = "Off";
            ns.note = "未选择可解析的应用：未应用分流规则";
            finish();
            return;
        }
        // 可信 WiFi（旁路由自带 VPN）直连模式：避免选中应用再进手机 Tailscale 表 52 造成双层 VPN 套娃；
        // 不切断 Tailscale、不改其出口节点配置，离开可信 WiFi 后随 rtnetlink 自动切回 table 52。
        const bool trustedBypassVpn = ns.wifiTrusted && localReady;
        if (!vpnReady && !trustedBypassVpn) {
            cleanupRulesLocked();
            lastKey_.clear();
            needsRetry_.store(true);
            ns.applied = false;
            ns.pathKind = "Unknown";
            ns.issues.push_back("Tailscale VPN 未就绪（table 52 无 default dev tailscale0）");
            ns.note = "VPN 未就绪：未应用分流规则（选中应用暂随系统默认路由；将在网络就绪后自动重试）";
            finish();
            return;
        }
        if (!localReady) {
            cleanupRulesLocked();
            lastKey_.clear();
            needsRetry_.store(true);
            ns.applied = false;
            ns.pathKind = "Unknown";
            ns.issues.push_back("无法确定活动本地网络表（dumpsys connectivity 解析失败或无默认路由）");
            ns.note = "本地出口未知：未应用分流规则（将在网络就绪后自动重试）";
            finish();
            return;
        }

        // 4) 未选应用 uid 列表 → 合并为连续 UID 区间（将 ~950 条单 UID 规则压缩到 ~30 条，提速 10-30x）
        std::vector<unsigned long long> bypass;
        bypass.reserve(pkg2id.size() * users.size());
        for (unsigned u : users) {
            for (const auto& kv : pkg2id) {
                const unsigned long long uid =
                    static_cast<unsigned long long>(u) * 100000ULL + kv.second;
                if (uid > 0xFFFFFFFFULL) continue;
                if (sel.count(uid)) continue;
                bypass.push_back(uid);
            }
        }
        std::sort(bypass.begin(), bypass.end());
        bypass.erase(std::unique(bypass.begin(), bypass.end()), bypass.end());
        const auto bypassRanges = compressUidRanges(bypass);

        // 选中应用目标表：
        //   · 可信 WiFi 且配置了旁路由 VPN 网关（如 192.168.5.2）→ 专用表 9451（via 192.168.5.2 dev wlan0）
        //   · 可信 WiFi 且未配置旁路由网关（WiFi DHCP 自身即为 VPN）→ localTable（wlan0）
        //   · 普通 WiFi / 移动流量 → Tailscale 表 52
        const bool useBypassVpnGw = trustedBypassVpn && !ns.wifiVpnGateway.empty();
        const std::string selTargetTable = useBypassVpnGw
                                               ? std::string("9451")
                                               : (trustedBypassVpn ? ns.localTable : std::string("52"));
        const bool wantV6Sel = trustedBypassVpn ? localV6 : v6VpnReady;
        const bool wantV6Bypass = trustedBypassVpn ? localV6 : (v6VpnReady && localV6);

        // 5) 计划键：未变化时先轻量回读内核规则计数（及表 9451 默认路由），确保未被外部清空（自愈）
        std::string key = "5|" + ns.localTable + "|" + selTargetTable + "|" +
                          (useBypassVpnGw ? ("G:" + ns.wifiVpnGateway) : "-") + "|" +
                          (trustedBypassVpn ? "T" : "-") + (vpnReady ? "v" : "-") + "|" +
                          (wantV6Sel ? "6" : "-") + (wantV6Bypass ? "L" : "-") + "|";
        for (auto u : sel) key += std::to_string(u) + ",";
        key += "|r:";
        for (const auto& rg : bypassRanges)
            key += std::to_string(rg.first) + "-" + std::to_string(rg.second) + ",";
        if (key == lastKey_ && stat_.applied) {
            const int cur45 = countPref("9450");
            const int cur46 = countPref("9460");
            const int cur45_6 = countPref6("9450");
            const int cur46_6 = countPref6("9460");
            bool tbl9451Ok = true;
            if (useBypassVpnGw) {
                const std::string tr = captureCmd(ipb + " -4 route show table 9451 2>/dev/null | grep -m1 '^default'");
                tbl9451Ok = (tr.find("via " + ns.wifiVpnGateway) != std::string::npos);
            }
            const std::string wantDnsMode = useBypassVpnGw ? ("bypass:" + ns.wifiVpnGateway) : "tailscale";
            const bool stillOk = tbl9451Ok && (dnsFixMode_ == wantDnsMode) &&
                                 cur45 == static_cast<int>(sel.size()) &&
                                 cur46 == static_cast<int>(bypassRanges.size()) &&
                                 (!wantV6Sel || cur45_6 == static_cast<int>(sel.size())) &&
                                 (!wantV6Bypass || cur46_6 == static_cast<int>(bypassRanges.size()));
            if (stillOk) {
                ns.applied = true;
                ns.pathKind = stat_.pathKind;
                ns.note = stat_.note;
                ns.issues = stat_.issues;
                ns.selRules = cur45;
                ns.bypassRules = cur46;
                ns.v6SelRules = cur45_6;
                ns.v6BypassRules = cur46_6;
                ns.ipv6Protected = wantV6Sel;
                ns.ipv6Direct = wantV6Bypass;
                ns.appliedRev = st.core.rev;
                needsRetry_.store(false);
                finish();
                return;
            }
        }

        // 6) 清理旧规则并批量写入（旁路由模式下先建专用表 9451）
        const std::string wantDnsMode = useBypassVpnGw ? ("bypass:" + ns.wifiVpnGateway) : "tailscale";
        cleanupRulesLocked(dnsFixMode_ != wantDnsMode);
        bool bypassTableOk = true;
        if (useBypassVpnGw) {
            bypassTableOk = setupBypassVpnTable(ipb, ns.localTable, ns.wifiVpnGateway);
        }
        // 自动防 DNS 污染（自有 pdm_dns / pdm_dns6 链 + 临时关闭 opportunistic DoT 防 223.5.5.5:853 绕过）：
        //   · 旁路由模式（如 xiuche 192.168.5.2）：UDP/53 DNAT → vpnGateway:53，拒绝 IPv6 UDP/53；
        //   · 内核 VPN 模式（普通 WiFi/流量）：不抢 shellscaled_dns，仅拒绝 fe80::/10 IPv6 DNS 绕过 + 关 opportunistic DoT。
        if (useBypassVpnGw) {
            applyDnsFixLocked(true, ns.wifiVpnGateway);
        } else {
            applyDnsFixLocked(false, "");
        }
        std::string batch;
        batch.reserve(64 * (sel.size() + bypassRanges.size()) + 256);
        for (auto u : sel) {
            batch += "rule add pref 9450 uidrange " + std::to_string(u) + "-" +
                     std::to_string(u) + " lookup " + selTargetTable + "\n";
        }
        for (const auto& rg : bypassRanges) {
            batch += "rule add pref 9460 uidrange " + std::to_string(rg.first) + "-" +
                     std::to_string(rg.second) + " lookup " + ns.localTable + "\n";
        }
        const bool batchOk = bypassTableOk && runIpBatch(batch);

        // IPv6 镜像分流：可信 WiFi 且本地有 v6 时全部走本地表（避免旁路由 v4 网关误写进 v6）；
        // 否则仅在 VPN 表 52 有 v6 默认时镜像分流。
        const std::string selTargetTable6 = trustedBypassVpn ? ns.localTable : std::string("52");
        std::string batch6;
        bool batch6Ok = true;
        if (wantV6Sel) {
            for (auto u : sel) {
                batch6 += "rule add pref 9450 uidrange " + std::to_string(u) + "-" +
                          std::to_string(u) + " lookup " + selTargetTable6 + "\n";
            }
            if (wantV6Bypass) {
                for (const auto& rg : bypassRanges) {
                    batch6 += "rule add pref 9460 uidrange " + std::to_string(rg.first) + "-" +
                              std::to_string(rg.second) + " lookup " + ns.localTable + "\n";
                }
            }
            if (!batch6.empty()) batch6Ok = runIpBatch6(batch6);
        }

        // 7) 回读校验（v4 + v6 + 表 9451 全部一致才算 applied）
        const int c45 = countPref("9450");
        const int c46 = countPref("9460");
        const int c45_6 = countPref6("9450");
        const int c46_6 = countPref6("9460");
        bool tbl9451Verified = true;
        if (useBypassVpnGw) {
            const std::string tr = captureCmd(ipb + " -4 route show table 9451 2>/dev/null | grep -m1 '^default'");
            tbl9451Verified = (tr.find("via " + ns.wifiVpnGateway) != std::string::npos);
        }
        const bool v4ok = batchOk && tbl9451Verified && c45 == static_cast<int>(sel.size()) &&
                          c46 == static_cast<int>(bypassRanges.size());
        const bool v6ok = batch6Ok &&
                          (!wantV6Sel || c45_6 == static_cast<int>(sel.size())) &&
                          (!wantV6Bypass || c46_6 == static_cast<int>(bypassRanges.size()));
        const bool verified = v4ok && v6ok;
        ns.applied = verified;
        ns.appliedRev = st.core.rev;
        ns.selRules = c45;
        ns.bypassRules = c46;
        ns.v6SelRules = c45_6;
        ns.v6BypassRules = c46_6;
        ns.ipv6Protected = verified && wantV6Sel;
        ns.ipv6Direct = verified && wantV6Bypass;
        if (verified) {
            if (useBypassVpnGw) ns.pathKind = "BypassRouterVPN";
            else if (trustedBypassVpn) ns.pathKind = "TrustedWifiDirect";
            else ns.pathKind = "TailscaleVPN";
        } else {
            ns.pathKind = "Unknown";
        }
        if (verified) {
            needsRetry_.store(false);
            if (useBypassVpnGw) {
                ns.note = "可信 WiFi（" + ns.wifiSsid + "）旁路由分流生效：选中应用→表 9451(" +
                          ns.wifiVpnGateway + ")；其余应用→本地表 " + ns.localTable;
                if (wantV6Bypass)
                    ns.note += "；IPv6 走 " + ns.localTable;
            } else if (trustedBypassVpn) {
                ns.note = "已连接可信 WiFi（" + ns.wifiSsid + "）：已跳过 Tailscale 表 52 防双层 VPN 套娃，全部应用直走本地表 " +
                          ns.localTable;
                if (wantV6Bypass)
                    ns.note += "；IPv6 已镜像走 " + ns.localTable;
                else
                    ns.note += "；本地表无 IPv6 默认路由，未写 IPv6 规则";
            } else {
                ns.note = "已应用按 UID 分流：选中应用→Tailscale VPN 表 52；其余应用→本地表 " +
                          ns.localTable;
                if (wantV6Bypass) {
                    ns.note += "；IPv6 已镜像分流（选中→52，未选→" + ns.localTable + "）";
                } else {
                    if (!v6VpnReady && localV6) {
                        ns.issues.push_back("table 52 无 IPv6 默认路由（如 shellscaled 开启了 exit-node-ipv6-local），已选应用 IPv6 将直走本地网络 " + ns.localTable);
                        ns.note += "；⚠️ table 52 缺 IPv6 默认路由，已选应用 IPv6 将直走本地网络（未分流）";
                    } else {
                        ns.note += "；IPv6 未分流（本地或 VPN 缺 IPv6 默认路由），未勾选应用 IPv6 随系统默认";
                    }
                }
            }
            lastKey_ = key;
        } else {
            needsRetry_.store(true);
            ns.issues.push_back("规则回读不一致：v4 selected=" + std::to_string(c45) + "/" +
                                std::to_string(sel.size()) + " bypass=" + std::to_string(c46) +
                                "/" + std::to_string(bypassRanges.size()) + " v6 selected=" +
                                std::to_string(c45_6) + "/" + std::to_string(wantV6Sel ? sel.size() : 0) +
                                " bypass=" + std::to_string(c46_6) + "/" +
                                std::to_string(wantV6Bypass ? bypassRanges.size() : 0));
            ns.note = "分流规则写入/回读校验失败（已回滚清理，稍后自动重试）";
            cleanupRulesLocked();
            lastKey_.clear();
        }
        finish();
#endif
    }

private:
#if defined(__linux__) || defined(__ANDROID__)
    static std::vector<std::pair<unsigned long long, unsigned long long>>
    compressUidRanges(const std::vector<unsigned long long>& sortedUids) {
        std::vector<std::pair<unsigned long long, unsigned long long>> out;
        if (sortedUids.empty()) return out;
        unsigned long long s = sortedUids[0];
        unsigned long long e = s;
        for (std::size_t i = 1; i < sortedUids.size(); ++i) {
            const unsigned long long u = sortedUids[i];
            if (u == e) continue;
            if (u == e + 1) {
                e = u;
            } else {
                out.emplace_back(s, e);
                s = e = u;
            }
        }
        out.emplace_back(s, e);
        return out;
    }
    static std::string ipBin() {
        if (::access("/system/bin/ip", X_OK) == 0) return "/system/bin/ip";
        return "ip";
    }
    static std::string captureCmd(const std::string& cmd) {
        std::string out;
        FILE* p = ::popen(cmd.c_str(), "r");
        if (!p) return out;
        char buf[1024];
        std::size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), p)) > 0 && out.size() < 262144) {
            out.append(buf, n);
        }
        (void)::pclose(p);
        return out;
    }
    static bool runIpBatch(const std::string& lines) {
        const std::string cmd = ipBin() + " -force -batch - 2>/dev/null";
        FILE* p = ::popen(cmd.c_str(), "w");
        if (!p) return false;
        const std::size_t w = std::fwrite(lines.data(), 1, lines.size(), p);
        const int rc = ::pclose(p);
        return w == lines.size() && rc == 0;
    }
    static bool runIpBatch6(const std::string& lines) {
        const std::string cmd = ipBin() + " -6 -force -batch - 2>/dev/null";
        FILE* p = ::popen(cmd.c_str(), "w");
        if (!p) return false;
        const std::size_t w = std::fwrite(lines.data(), 1, lines.size(), p);
        const int rc = ::pclose(p);
        return w == lines.size() && rc == 0;
    }
    static bool isSafeTableName(const std::string& iface) {
        if (iface.empty() || iface.size() > 20) return false;
        for (char ch : iface) {
            const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                            (ch >= '0' && ch <= '9') || ch == '_';
            if (!ok) return false;
        }
        return true;
    }
    static int countPrefInOutput(const std::string& out, const char* pref) {
        const std::string needle = std::string(pref) + ":";
        int count = 0;
        std::size_t pos = 0;
        while (pos < out.size()) {
            const std::size_t eol = out.find('\n', pos);
            if (out.compare(pos, needle.size(), needle) == 0) ++count;
            if (eol == std::string::npos) break;
            pos = eol + 1;
        }
        return count;
    }
    static int countPref(const char* pref) {
        const std::string out = captureCmd(ipBin() + " rule show 2>/dev/null");
        return countPrefInOutput(out, pref);
    }
    static int countPref6(const char* pref) {
        const std::string out = captureCmd(ipBin() + " -6 rule show 2>/dev/null");
        return countPrefInOutput(out, pref);
    }
    std::string detectLocalTable(const std::string& ipb) const {
        const std::string out = captureCmd(
            "dumpsys connectivity 2>/dev/null | grep -E 'Active default network|NetworkAgentInfo\\{network\\{'");
        if (!out.empty()) {
            // 先完整扫描拿到纯数字 netId，再二次扫描匹配对应 NetworkAgentInfo（不依赖行顺序）
            std::string netId;
            {
                std::istringstream iss(out);
                std::string line;
                while (std::getline(iss, line)) {
                    const std::size_t p = line.find("Active default network:");
                    if (p != std::string::npos) {
                        std::istringstream ts(line.substr(p + 23));
                        std::string cand;
                        ts >> cand;
                        bool digits = !cand.empty() && cand.size() <= 10;
                        for (char ch : cand) if (ch < '0' || ch > '9') { digits = false; break; }
                        if (digits) netId = cand;
                    }
                }
            }
            if (!netId.empty()) {
                const std::string target = "NetworkAgentInfo{network{" + netId + "}";
                std::istringstream iss(out);
                std::string line;
                while (std::getline(iss, line)) {
                    if (line.find(target) == std::string::npos) continue;
                    const std::size_t q = line.find("InterfaceName: ");
                    if (q == std::string::npos) continue;
                    std::string iface;
                    std::istringstream is(line.substr(q + 15));
                    is >> iface;
                    if (isSafeTableName(iface)) return iface;
                }
            }
        }
        // 回退：若 dumpsys 过渡态未就绪，检查 ip -4 route default 是否存在唯一物理接口表（排除 tailscale0/dummy0）
        const std::string routes = captureCmd(ipb + " -4 route show table all 2>/dev/null | grep '^default '");
        if (!routes.empty()) {
            std::string found;
            std::istringstream iss(routes);
            std::string line;
            while (std::getline(iss, line)) {
                std::istringstream ts(line);
                std::string tok, dev, tbl;
                while (ts >> tok) {
                    if (tok == "dev") ts >> dev;
                    else if (tok == "table") ts >> tbl;
                }
                if (dev == "tailscale0" || dev == "dummy0" || dev == "lo") continue;
                if (!isSafeTableName(tbl) || tbl != dev) continue;
                if (found.empty()) found = tbl;
                else if (found != tbl) return ""; // 多个本地默认表并存时不盲猜
            }
            if (!found.empty()) return found;
        }
        return "";
    }
    void loadPackagesCached(const std::string& sysRoot) {
        const std::string plist = sysRoot + "/data/system/packages.list";
        struct stat pst{};
        const bool hasStat = (::stat(plist.c_str(), &pst) == 0);
        if (hasStat && pkgCacheLoaded_ && pkgCacheRoot_ == sysRoot &&
            pst.st_mtime == pkgCacheMtime_ && pst.st_size == pkgCacheSize_) {
            return;
        }
        std::map<std::string, unsigned> pkg2id;
        {
            std::ifstream f(plist.c_str(), std::ios::binary);
            std::string ln;
            while (std::getline(f, ln)) {
                std::istringstream iss(ln);
                std::string name;
                long long uid = -1;
                if (!(iss >> name >> uid)) continue;
                if (!validToken(name, 1, 128)) continue;
                if (uid < 10000 || uid > 19999) continue;
                pkg2id[name] = static_cast<unsigned>(uid);
            }
        }
        std::set<unsigned> users;
        users.insert(0);
        {
            std::error_code ec;
            std::filesystem::directory_iterator it(sysRoot + "/data/user", ec);
            const std::filesystem::directory_iterator end;
            while (!ec && it != end) {
                std::error_code ec2;
                if (it->is_directory(ec2) && !ec2) {
                    const std::string nm = it->path().filename().string();
                    bool digits = !nm.empty() && nm.size() <= 3;
                    for (char ch : nm) if (ch < '0' || ch > '9') { digits = false; break; }
                    if (digits) {
                        const unsigned long u = std::strtoul(nm.c_str(), nullptr, 10);
                        if (u <= 99) users.insert(static_cast<unsigned>(u));
                    }
                }
                it.increment(ec);
            }
        }
        pkg2idCache_ = std::move(pkg2id);
        usersCache_ = std::move(users);
        pkgCacheRoot_ = sysRoot;
        pkgCacheMtime_ = hasStat ? pst.st_mtime : 0;
        pkgCacheSize_ = hasStat ? pst.st_size : 0;
        pkgCacheLoaded_ = true;
    }
    static bool setupBypassVpnTable(const std::string& ipb, const std::string& localTable,
                                    const std::string& vpnGw) {
        if (!isSafeTableName(localTable) || !validIpv4Literal(vpnGw)) return false;
        // 建本模块专用路由表 9451：复制本地直连网段（如 192.168.5.0/24）保证局域网/主路由可达，
        // 默认路由指向旁路由 VPN 网关（如 192.168.5.2 onlink）。
        std::string batch = "route flush table 9451\n";
        const std::string localRoutes = captureCmd(ipb + " -4 route show table " + localTable + " 2>/dev/null");
        std::istringstream iss(localRoutes);
        std::string line;
        while (std::getline(iss, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (line.empty()) continue;
            if (line.rfind("default ", 0) == 0 || line == "default") continue;
            // 只复制安全字符的直连网段路由
            bool safe = true;
            for (char ch : line) {
                const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                (ch >= '0' && ch <= '9') || ch == '.' || ch == '/' ||
                                ch == ' ' || ch == '_' || ch == '-' || ch == ':';
                if (!ok) { safe = false; break; }
            }
            if (safe) batch += "route replace " + line + " table 9451\n";
        }
        batch += "route replace default via " + vpnGw + " dev " + localTable + " table 9451 onlink\n";
        return runIpBatch(batch);
    }
    void applyDnsFixLocked(bool bypassMode, const std::string& vpnGw) {
        const std::string wantMode = bypassMode ? ("bypass:" + vpnGw) : "tailscale";
        if (dnsFixMode_ == wantMode) return;
        cleanupDnsFixLocked();
        // 1) 临时关闭系统 opportunistic Private DNS，防 Android 16 升级到 223.5.5.5:853 DoT 绕过代理导致污染
        if (!savedDnsModeValid_) {
            std::string cur = captureCmd("settings get global private_dns_mode 2>/dev/null");
            while (!cur.empty() && (cur.back() == '\n' || cur.back() == '\r' || cur.back() == ' ')) cur.pop_back();
            if (cur == "null" || cur.empty()) cur = "opportunistic";
            if (cur == "off" || cur == "opportunistic" || cur == "hostname") {
                savedDnsMode_ = cur;
                savedDnsModeValid_ = true;
            }
        }
        (void)captureCmd("settings put global private_dns_mode off 2>/dev/null");
        // 2) 自有 iptables/ip6tables 链
        if (bypassMode && validIpv4Literal(vpnGw)) {
            const std::string cmd =
                "iptables -w -t nat -N pdm_dns 2>/dev/null || iptables -w -t nat -F pdm_dns\n"
                "iptables -w -t nat -A pdm_dns -d " + vpnGw + "/32 -j RETURN\n"
                "iptables -w -t nat -A pdm_dns -d 127.0.0.0/8 -j RETURN\n"
                "iptables -w -t nat -A pdm_dns -p udp -j DNAT --to-destination " + vpnGw + ":53\n"
                "iptables -w -t nat -I OUTPUT 1 -p udp --dport 53 -j pdm_dns\n"
                "ip6tables -w -t filter -N pdm_dns6 2>/dev/null || ip6tables -w -t filter -F pdm_dns6\n"
                "ip6tables -w -t filter -A pdm_dns6 -d ::1/128 -j RETURN\n"
                "ip6tables -w -t filter -A pdm_dns6 -p udp -j REJECT --reject-with icmp6-port-unreachable\n"
                "ip6tables -w -t filter -I OUTPUT 1 -p udp --dport 53 -j pdm_dns6\n";
            (void)captureCmd(cmd);
        } else {
            // 内核 VPN 模式：不劫持 IPv4 UDP/53（由 shellscaled_dns 接管），仅拦截 fe80::/10 IPv6 DNS 绕过
            const std::string cmd =
                "ip6tables -w -t filter -N pdm_dns6 2>/dev/null || ip6tables -w -t filter -F pdm_dns6\n"
                "ip6tables -w -t filter -A pdm_dns6 -d fe80::/10 -p udp -j REJECT --reject-with icmp6-port-unreachable\n"
                "ip6tables -w -t filter -I OUTPUT 1 -p udp --dport 53 -j pdm_dns6\n";
            (void)captureCmd(cmd);
        }
        dnsFixMode_ = wantMode;
    }
    void cleanupDnsFixLocked() {
        const std::string cmd =
            "i=0; while [ \"$i\" -lt 8 ] && iptables -w -t nat -D OUTPUT -p udp --dport 53 -j pdm_dns 2>/dev/null; do i=$((i+1)); done\n"
            "iptables -w -t nat -F pdm_dns 2>/dev/null; iptables -w -t nat -X pdm_dns 2>/dev/null\n"
            "i=0; while [ \"$i\" -lt 8 ] && ip6tables -w -t filter -D OUTPUT -p udp --dport 53 -j pdm_dns6 2>/dev/null; do i=$((i+1)); done\n"
            "ip6tables -w -t filter -F pdm_dns6 2>/dev/null; ip6tables -w -t filter -X pdm_dns6 2>/dev/null\n";
        (void)captureCmd(cmd);
        if (savedDnsModeValid_) {
            (void)captureCmd("settings put global private_dns_mode " + savedDnsMode_ + " 2>/dev/null");
            savedDnsModeValid_ = false;
            savedDnsMode_.clear();
        }
        dnsFixMode_.clear();
    }
    void cleanupRulesLocked(bool alsoDns = true) {
        if (alsoDns) cleanupDnsFixLocked();
        const int n45 = countPref("9450");
        const int n46 = countPref("9460");
        std::string batch;
        if (n45 > 0 || n46 > 0) {
            for (int i = 0; i < n45 + 1; ++i) batch += "rule del pref 9450\n";
            for (int i = 0; i < n46 + 1; ++i) batch += "rule del pref 9460\n";
        }
        batch += "route flush table 9451\n";
        (void)runIpBatch(batch);
        const int n45_6 = countPref6("9450");
        const int n46_6 = countPref6("9460");
        if (n45_6 > 0 || n46_6 > 0) {
            std::string batch6;
            for (int i = 0; i < n45_6 + 1; ++i) batch6 += "rule del pref 9450\n";
            for (int i = 0; i < n46_6 + 1; ++i) batch6 += "rule del pref 9460\n";
            (void)runIpBatch6(batch6);
        }
    }
    void watchLoop() {
        int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
        if (nl < 0) return;
        sockaddr_nl addr{};
        addr.nl_family = AF_NETLINK;
        addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_ROUTE;
        if (::bind(nl, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(nl);
            return;
        }
        watcherAlive_.store(true);
        char buf[8192];
        int retryAttempt = 0;
        // 自我反馈/事件风暴保护：记录单调时钟窗口内触发次数
        auto monoSec = []() -> long long {
            struct timespec m{};
            ::clock_gettime(CLOCK_MONOTONIC, &m);
            return static_cast<long long>(m.tv_sec);
        };
        long long windowStart = monoSec();
        int windowCount = 0;
        bool coolDown = false;
        while (!stop_.load()) {
            // 正常稳态或关闭态严格 poll(-1)，零定时轮询、零空闲 CPU；
            // 仅在过渡态未就绪时最多有界退避重试 5 次（1s/2s/4s/8s/16s），之后回到 poll(-1)。
            int timeoutMs = -1;
            if (coolDown) {
                timeoutMs = 5000;
            } else if (needsRetry_.load() && retryAttempt < 5) {
                timeoutMs = 1000 << retryAttempt;
            }
            struct pollfd fds[2]{};
            fds[0].fd = nl;
            fds[0].events = POLLIN;
            fds[1].fd = wake_[0];
            fds[1].events = POLLIN;
            const int pr = ::poll(fds, 2, timeoutMs);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (fds[1].revents & POLLIN) break;
            if (pr == 0) {
                if (stop_.load()) break;
                if (coolDown) {
                    coolDown = false;
                    windowStart = monoSec();
                    windowCount = 0;
                    // 冷却结束先排空旧事件，再做一次状态同步
                    while (::recv(nl, buf, sizeof(buf), 0) > 0) {}
                } else {
                    ++retryAttempt;
                }
                std::function<void()> cb;
                {
                    std::lock_guard<std::mutex> lk(cbMu_);
                    cb = reapply_;
                }
                if (cb) {
                    try { cb(); } catch (...) {}
                }
                // 吃掉模块自身写入路由/规则产生的 netlink 回声，防止自我反馈死循环
                while (::recv(nl, buf, sizeof(buf), 0) > 0) {}
                if (!needsRetry_.load()) retryAttempt = 0;
                continue;
            }
            if (fds[0].revents & POLLIN) {
                while (::recv(nl, buf, sizeof(buf), 0) > 0) {}
                if (coolDown) continue;
                const struct timespec ts{0, 200 * 1000 * 1000};
                ::nanosleep(&ts, nullptr);
                while (::recv(nl, buf, sizeof(buf), 0) > 0) {}
                if (stop_.load()) break;
                const long long now = monoSec();
                if (now - windowStart >= 5) {
                    windowStart = now;
                    windowCount = 0;
                }
                if (++windowCount > 6) {
                    // 5 秒内事件风暴超过 6 次：进入 5 秒冷却，绝不无限循环刷系统
                    coolDown = true;
                    continue;
                }
                // 仅当之前未失败重试中时重置；避免自身回声不断绕过 5 次退避上限
                if (!needsRetry_.load()) retryAttempt = 0;
                std::function<void()> cb;
                {
                    std::lock_guard<std::mutex> lk(cbMu_);
                    cb = reapply_;
                }
                if (cb) {
                    try { cb(); } catch (...) {}
                }
                // 吃掉模块自身写入路由/规则产生的 netlink 回声
                while (::recv(nl, buf, sizeof(buf), 0) > 0) {}
                if (!needsRetry_.load()) retryAttempt = 0;
            }
        }
        watcherAlive_.store(false);
        ::close(nl);
    }
#endif

    mutable std::mutex mu_;
    Stat stat_;
    std::string lastKey_;
    std::mutex cbMu_;
    std::function<void()> reapply_;
    std::atomic<bool> watcherStarted_{false};
    std::atomic<bool> watcherAlive_{false};
    std::atomic<bool> needsRetry_{false};
    std::atomic<bool> stop_{false};
    std::atomic<bool> down_{false};
#if defined(__linux__) || defined(__ANDROID__)
    std::map<std::string, unsigned> pkg2idCache_;
    std::set<unsigned> usersCache_;
    std::string pkgCacheRoot_;
    time_t pkgCacheMtime_ = 0;
    off_t pkgCacheSize_ = 0;
    bool pkgCacheLoaded_ = false;
    std::string dnsFixMode_;
    std::string savedDnsMode_;
    bool savedDnsModeValid_ = false;
    std::thread watcher_;
    int wake_[2] = {-1, -1};
#endif
};

} // namespace pdm
