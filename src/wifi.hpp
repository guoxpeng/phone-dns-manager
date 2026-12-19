// wifi.hpp — 只读 WiFi 观察（SSID / 网关 / 接口）与可信 WiFi 匹配
//
// 仅读取系统状态（settings wifi_on、cmd wifi status / dumpsys wifi、ip route show table wlan0），
// 绝不写 WiFi 设置、不改连接、不触碰其他模块。
// 主机（非 Linux/Android）编译为空观察（connected=false），仅用于单元测试。
#pragma once

#include "platform_stub.hpp"

#include <cstdio>
#include <string>
#include <vector>

#if defined(__linux__) || defined(__ANDROID__)
#include <sstream>
#endif

namespace pdm {

struct WifiObservation {
    bool connected = false;
    std::string ssid;
    std::string gateway;
    std::string iface;
    std::string note;
};

inline std::string sanitizeSsid(const std::string& in) {
    std::string o;
    o.reserve(in.size());
    for (unsigned char ch : in) {
        if (ch < 0x20 || ch == 0x7f) { o.push_back(' '); continue; }
        if (ch == '"') { o.push_back('\''); continue; }
        o.push_back(static_cast<char>(ch));
    }
    while (!o.empty() && (o.front() == ' ' || o.front() == '\t')) o.erase(o.begin());
    while (!o.empty() && (o.back() == ' ' || o.back() == '\t')) o.pop_back();
    return o;
}

// cmd wifi status：`Wifi is connected to "SSID"` 
inline std::string parseSsidFromWifiStatus(const std::string& out) {
    const std::string key = "Wifi is connected to \"";
    const std::size_t p = out.find(key);
    if (p == std::string::npos) return "";
    const std::size_t b = p + key.size();
    const std::size_t q = out.find('"', b);
    if (q == std::string::npos || q - b > 200) return "";
    return out.substr(b, q - b);
}

// dumpsys wifi：`mWifiInfo SSID: xxx, BSSID: ...`（SSID 可能带引号或含空格/UTF-8）
inline std::string parseSsidFromDumpsys(const std::string& out) {
    const std::size_t p = out.find("mWifiInfo ");
    if (p == std::string::npos) return "";
    const std::size_t s = out.find("SSID: ", p);
    if (s == std::string::npos || s - p > 800) return "";
    const std::size_t b = s + 6;
    const std::size_t e = out.find(',', b);
    if (e == std::string::npos || e - b > 200) return "";
    std::string v = out.substr(b, e - b);
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
    return v;
}

inline std::string validIfaceName(const std::string& s) {
    if (s.empty() || s.size() > 20) return "";
    for (char ch : s) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!ok) return "";
    }
    return s;
}

// cmd wifi status：`ConcreteClientModeManager{... iface=wlan0 ...}`
inline std::string parseIfaceFromWifiStatus(const std::string& out) {
    const std::string key = "iface=";
    const std::size_t p = out.find(key);
    if (p == std::string::npos) return "";
    const std::size_t b = p + key.size();
    std::size_t e = b;
    while (e < out.size() && e - b < 20) {
        const char ch = out[e];
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!ok) break;
        ++e;
    }
    return validIfaceName(out.substr(b, e - b));
}

inline WifiObservation probeWifi() {
    WifiObservation w;
#if defined(__linux__) || defined(__ANDROID__)
    auto cap = [](const std::string& cmd) -> std::string {
        std::string out;
        FILE* p = ::popen(cmd.c_str(), "r");
        if (!p) return out;
        char buf[1024];
        std::size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), p)) > 0 && out.size() < 200000) out.append(buf, n);
        (void)::pclose(p);
        return out;
    };
    // 1) WiFi 开关：关闭则直接判定未连接
    std::string onoff = cap("settings get global wifi_on 2>/dev/null");
    const std::size_t nl = onoff.find_first_of("\r\n");
    if (nl != std::string::npos) onoff.erase(nl);
    if (onoff != "1") { w.note = "WiFi 已关闭或未启用"; return w; }
    // 2) SSID 与接口名（优先 cmd wifi status，失败回退 dumpsys wifi 的 mWifiInfo）
    const std::string wifiStatus = cap("cmd wifi status 2>/dev/null");
    std::string ssid = parseSsidFromWifiStatus(wifiStatus);
    std::string probedIface = parseIfaceFromWifiStatus(wifiStatus);
    if (probedIface.empty()) probedIface = "wlan0";
    if (ssid.empty())
        ssid = parseSsidFromDumpsys(cap("dumpsys wifi 2>/dev/null | grep -m1 'mWifiInfo'"));
    ssid = sanitizeSsid(ssid);
    if (ssid.empty() || ssid == "<unknown ssid>" || ssid == "<none>") {
        w.note = "WiFi 未连接（无 SSID 或 SSID 不可见）";
        return w;
    }
    // 3) 对应 WiFi 表默认路由 → 网关 / 接口（不再写死 wlan0）
    const std::string r = cap("ip -4 route show table " + probedIface + " 2>/dev/null | grep -m1 '^default'");
    std::string gw, ifc;
    if (!r.empty()) {
        std::istringstream iss(r);
        std::string tok;
        while (iss >> tok) {
            if (tok == "via") iss >> gw;
            else if (tok == "dev") iss >> ifc;
        }
    }
    if (!gw.empty() && !validDnsToken(gw)) gw.clear();
    ifc = validIfaceName(ifc);
    if (ifc.empty()) ifc = probedIface;
    w.connected = true;
    w.ssid = ssid;
    w.gateway = gw;
    w.iface = ifc;
    w.note = gw.empty() ? "当前 WiFi 已连接（未取到网关）" : "当前 WiFi 已连接";
#else
    w.note = "主机模拟：无 WiFi 观察";
#endif
    return w;
}

// 科学 WiFi 匹配：按 SSID 精准匹配；主网关由系统连接 WiFi 时自动获取，不要求用户手填/强绑定。
inline const TrustedWifi* wifiTrustedEntry(const std::vector<TrustedWifi>& list, const WifiObservation& w) {
    if (!w.connected) return nullptr;
    for (const TrustedWifi& e : list) {
        if (e.ssid == w.ssid) return &e;
    }
    return nullptr;
}

inline bool wifiTrustedMatch(const std::vector<TrustedWifi>& list, const WifiObservation& w) {
    return wifiTrustedEntry(list, w) != nullptr;
}

} // namespace pdm
