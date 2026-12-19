// unit_tests.cpp — 主机单元测试（整改 P0-01/P0-02/P0-03：协议、配置、CAS、去重）
// 构建：见 CMakeLists.txt 的 pdm_unit_tests；或 build-host.sh。
#include "control.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

#if defined(_WIN32)
#include <process.h>
#define PDM_GETPID _getpid
#else
#include <unistd.h>
#define PDM_GETPID getpid
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s\n", what);
    }
}

using pdm::json::Value;
using pdm::control::DaemonCore;

bool parseObj(const std::string& s, Value& v) {
    std::string err;
    return pdm::json::parse(s, v, err) && v.isObject();
}

std::string strOf(const std::string& resp, const char* key) {
    Value v;
    if (!parseObj(resp, v)) return "";
    auto it = v.obj.find(key);
    if (it == v.obj.end() || !it->second.isString()) return "";
    return it->second.str;
}

bool boolOf(const std::string& resp, const char* key, bool def = false) {
    Value v;
    if (!parseObj(resp, v)) return def;
    auto it = v.obj.find(key);
    if (it == v.obj.end() || !it->second.isBool()) return def;
    return it->second.b;
}

long long intOf(const std::string& resp, const char* key, long long def = -999) {
    Value v;
    if (!parseObj(resp, v)) return def;
    auto it = v.obj.find(key);
    if (it == v.obj.end() || !it->second.isNumber()) return def;
    return it->second.num;
}

std::string mkSetBool(const char* field, bool val, long long rev, const char* opid) {
    return std::string("{\"op\":\"config.set\",\"field\":\"") + field + "\",\"value\":" +
           (val ? "true" : "false") + ",\"expectedRevision\":" + std::to_string(rev) +
           ",\"opId\":\"" + opid + "\"}";
}

void testJson() {
    Value v;
    std::string err;
    check(pdm::json::parse("{\"a\":1,\"b\":\"x\"}", v, err) && v.isObject(), "json basic object");
    check(!pdm::json::parse("{\"a\":1,\"a\":2}", v, err), "json duplicate key rejected");
    check(!pdm::json::parse("{\"a\":1} trailing", v, err), "json trailing garbage rejected");
    check(!pdm::json::parse("{\"a\":01}", v, err), "json leading zero rejected");
    check(!pdm::json::parse("{\"a\":1.5}", v, err), "json float rejected");
    check(!pdm::json::parse("{\"a\":1e3}", v, err), "json exponent rejected");
    check(!pdm::json::parse("{\"a\":\"unterminated}", v, err), "json unterminated string rejected");
    check(!pdm::json::parse("{\"a\":[1,2}", v, err), "json unterminated array rejected");
    check(!pdm::json::parse("{\"a\":\"\\u0041\"}", v, err), "json \\u escape rejected");
    check(pdm::json::parse("{\"a\":\"x\\ny\"}", v, err) && v.obj.at("a").str == "x\ny",
          "json newline escape accepted");
    check(!pdm::json::parse("{\"a\":\"line1\nline2\"}", v, err), "json raw control char rejected");
    check(!pdm::json::parse("[[[[[[[[1]]]]]]]]", v, err), "json depth limit");

    std::string longStr = "{\"a\":\"" + std::string(600, 'x') + "\"}";
    check(!pdm::json::parse(longStr, v, err), "json string length limit");

    std::string bigArr = "{\"a\":[";
    for (int i = 0; i < 1100; ++i) bigArr += (i ? ",1" : "1");
    bigArr += "]}";
    check(!pdm::json::parse(bigArr, v, err), "json array length limit");

    check(!pdm::json::parse("{\"a\":99999999999999999999999}", v, err), "json number overflow");

    Value arr;
    check(pdm::json::parse("[\"com.a\",\"com.b\"]", arr, err) && arr.isArray() && arr.arr.size() == 2,
          "json string array");
}

void testProtocol(const std::filesystem::path& tmpDir) {
    const std::filesystem::path cfg = tmpDir / "config.json";
    std::filesystem::remove(cfg);

    DaemonCore core;
    std::string err;
    check(core.init(cfg.string(), err), "init fresh config");

    // status baseline
    std::string st = core.handleLine("{\"op\":\"status\"}");
    check(boolOf(st, "ok"), "status ok");
    check(strOf(st, "mode") == "off", "status initial mode off");
    check(intOf(st, "configRev", -1) == 0, "status initial rev 0");
    check(boolOf(st, "capabilitiesMissing"), "status capabilitiesMissing true");
    check(!boolOf(st, "applied", true), "status applied false");

    // invalid requests
    check(strOf(core.handleLine("not json"), "code") == "invalid_json", "invalid json");
    check(strOf(core.handleLine("{\"op\":\"bogus\"}"), "code") == "unsupported_op", "unknown op");
    check(strOf(core.handleLine("{\"op\":\"status\",\"x\":1}"), "code") == "unknown_field", "status extra key");
    check(strOf(core.handleLine("{\"op\":\"config.set\",\"field\":\"enabled\",\"value\":true,\"expectedRevision\":0}"),
                 "code") == "invalid_opid", "missing opId");
    check(strOf(core.handleLine("{\"op\":\"config.set\",\"field\":\"bogus\",\"value\":true,\"expectedRevision\":0,\"opId\":\"op-00000001\"}"),
                 "code") == "unknown_field", "unknown config field");
    check(strOf(core.handleLine("{\"op\":\"config.set\",\"field\":\"enabled\",\"value\":\"yes\",\"expectedRevision\":0,\"opId\":\"op-00000002\"}"),
                 "code") == "invalid_arg", "non-bool value rejected");
    check(strOf(core.handleLine("{\"op\":\"config.set\",\"field\":\"enabled\",\"value\":true,\"expectedRevision\":0,\"opId\":\"op-00000003\",\"zzz\":1}"),
                 "code") == "unknown_field", "extra key on config.set rejected");

    // valid writes + mode semantics (enabled && !abroad => On; abroad => Bypass; !enabled => Off)
    std::string r1 = core.handleLine(mkSetBool("enabled", true, 0, "op-00000010"));
    check(boolOf(r1, "ok") && strOf(r1, "code") == "config_updated" && intOf(r1, "desiredRevision") == 1,
          "set enabled true rev 0 -> rev 1");
    check(!boolOf(r1, "applied", true), "config.set never reports applied");
    st = core.handleLine("{\"op\":\"status\"}");
    check(strOf(st, "mode") == "on", "mode: enabled && !abroad => on");
    check(boolOf(st, "enabled") && !boolOf(st, "abroad"), "status enabled true abroad false");

    std::string r2 = core.handleLine(mkSetBool("abroad", true, 1, "op-00000011"));
    check(boolOf(r2, "ok") && intOf(r2, "desiredRevision") == 2, "set abroad true rev 1 -> rev 2");
    st = core.handleLine("{\"op\":\"status\"}");
    check(strOf(st, "mode") == "bypass", "mode: enabled && abroad => bypass");

    std::string r3 = core.handleLine(mkSetBool("enabled", false, 2, "op-00000012"));
    check(boolOf(r3, "ok") && intOf(r3, "desiredRevision") == 3, "set enabled false rev 2 -> rev 3");
    st = core.handleLine("{\"op\":\"status\"}");
    check(strOf(st, "mode") == "off", "mode: !enabled => off");

    // no semantic change → no rev bump, code no_change
    std::string r4 = core.handleLine(mkSetBool("enabled", false, 3, "op-00000013"));
    check(boolOf(r4, "ok") && strOf(r4, "code") == "no_change" && intOf(r4, "desiredRevision") == 3,
          "no_change keeps rev 3");

    // stale revision conflict
    std::string r5 = core.handleLine(mkSetBool("enabled", true, 0, "op-00000014"));
    check(!boolOf(r5, "ok", true) && strOf(r5, "code") == "stale_revision" && intOf(r5, "currentRev") == 3,
          "stale_revision with currentRev");

    // idempotent dedup: same opId + same request returns cached response, rev unchanged
    std::string dup = core.handleLine(mkSetBool("abroad", true, 1, "op-00000011"));
    check(dup == r2, "same opId+same request returns identical response");
    check(intOf(core.handleLine("{\"op\":\"config.get\"}"), "rev") == 3, "dedup did not bump rev");

    // same opId + different request → conflict
    std::string conflict = core.handleLine(mkSetBool("abroad", false, 1, "op-00000011"));
    check(strOf(conflict, "code") == "opid_conflict", "same opId different request rejected");

    // selected: string list + object with user/pinnedExit
    std::string s1 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"selected\",\"value\":[\"com.a\",\"com.b\"],\"expectedRevision\":3,\"opId\":\"op-00000015\"}");
    check(boolOf(s1, "ok") && intOf(s1, "desiredRevision") == 4, "set selected strings -> rev 4");
    std::string cg1 = core.handleLine("{\"op\":\"config.get\"}");
    check(cg1.find("\"package\":\"com.a\"") != std::string::npos &&
          cg1.find("\"user\":0") != std::string::npos &&
          cg1.find("\"pinnedExit\":\"\"") != std::string::npos,
          "config.get normalizes string selection to object");

    std::string sBad = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"selected\",\"value\":[\"com.a\",\"com.a\"],\"expectedRevision\":4,\"opId\":\"op-00000016\"}");
    check(strOf(sBad, "code") == "invalid_arg", "duplicate selection rejected");
    check(intOf(core.handleLine("{\"op\":\"config.get\"}"), "rev") == 4, "rejected write keeps rev");

    std::string sBadPkg = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"selected\",\"value\":[\"bad pkg!\"],\"expectedRevision\":4,\"opId\":\"op-00000017\"}");
    check(strOf(sBadPkg, "code") == "invalid_arg", "invalid package rejected");

    std::string s2 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"selected\",\"value\":[{\"package\":\"com.c\",\"user\":10,\"pinnedExit\":\"exit1\"}],\"expectedRevision\":4,\"opId\":\"op-00000018\"}");
    check(boolOf(s2, "ok") && intOf(s2, "desiredRevision") == 5, "set selected object -> rev 5");
    std::string cg2 = core.handleLine("{\"op\":\"config.get\"}");
    check(cg2.find("\"user\":10") != std::string::npos && cg2.find("\"pinnedExit\":\"exit1\"") != std::string::npos,
          "config.get keeps user and pinnedExit");

    // dns
    std::string d1 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dns\",\"china\":\"223.5.5.5\",\"trust\":\"dns.example:853\",\"ipv6Auto\":false,\"expectedRevision\":5,\"opId\":\"op-00000019\"}");
    check(boolOf(d1, "ok") && intOf(d1, "desiredRevision") == 6, "set dns -> rev 6");
    std::string cg3 = core.handleLine("{\"op\":\"config.get\"}");
    check(strOf(cg3, "chinaDns") == "223.5.5.5" && strOf(cg3, "trustDns") == "dns.example:853" &&
          !boolOf(cg3, "ipv6Auto", true), "dns persisted in state");
    std::string dBad = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dns\",\"china\":\"bad host\",\"trust\":\"x\",\"expectedRevision\":6,\"opId\":\"op-00000020\"}");
    check(strOf(dBad, "code") == "invalid_arg", "invalid dns endpoint rejected");

    // apply
    std::string ap = core.handleLine("{\"op\":\"apply\",\"expectedRevision\":6,\"opId\":\"op-00000021\"}");
    check(boolOf(ap, "ok") && strOf(ap, "code") == "apply_requested" && !boolOf(ap, "applied", true),
          "apply accepted but not applied");
    std::string apStale = core.handleLine("{\"op\":\"apply\",\"expectedRevision\":5,\"opId\":\"op-00000022\"}");
    check(strOf(apStale, "code") == "stale_revision", "apply stale revision");

    // operation.get
    std::string og = core.handleLine("{\"op\":\"operation.get\",\"id\":\"op-00000010\"}");
    check(boolOf(og, "ok") && boolOf(og, "found"), "operation.get found");
    std::string og2 = core.handleLine("{\"op\":\"operation.get\",\"id\":\"op-99999999\"}");
    check(boolOf(og2, "ok") && !boolOf(og2, "found", true), "operation.get unknown");

    // 可信 WiFi：wifi.list 可用（主机模拟未连接）；wifi.mark 未连接时拒绝；参数校验严格
    std::string wl = core.handleLine("{\"op\":\"wifi.list\"}");
    check(boolOf(wl, "ok") && wl.find("\"connected\":false") != std::string::npos &&
          wl.find("\"trusted\":[]") != std::string::npos,
          "wifi.list ok (host: disconnected, empty trusted)");
    std::string wm = core.handleLine("{\"op\":\"wifi.mark\",\"expectedRevision\":6,\"opId\":\"op-00000023\"}");
    check(!boolOf(wm, "ok", true) && strOf(wm, "code") == "wifi_unavailable",
          "wifi.mark on host rejected (no connected wifi)");
    check(strOf(core.handleLine("{\"op\":\"wifi.mark\",\"opId\":\"op-00000024\"}"), "code") == "invalid_request",
          "wifi.mark requires expectedRevision");
    check(strOf(core.handleLine("{\"op\":\"wifi.mark\",\"expectedRevision\":6,\"opId\":\"x\"}"), "code") == "invalid_opid",
          "wifi.mark rejects bad opId");
    check(strOf(core.handleLine("{\"op\":\"wifi.unmark\",\"index\":1,\"expectedRevision\":6,\"opId\":\"op-00000025\"}"),
                "code") == "invalid_arg", "wifi.unmark out-of-range index rejected");
    check(strOf(core.handleLine("{\"op\":\"wifi.unmark\",\"index\":\"a\",\"expectedRevision\":6,\"opId\":\"op-00000026\"}"),
                "code") == "invalid_arg", "wifi.unmark non-int index rejected");
    check(strOf(core.handleLine("{\"op\":\"wifi.list\",\"foo\":1}"), "code") == "unknown_field",
          "wifi.list rejects unknown field");
    // 仍明确未实现的高风险操作
    check(strOf(core.handleLine("{\"op\":\"vpn.restore\",\"opId\":\"op-00000027\"}"), "code") == "unsupported",
          "vpn.restore remains unsupported");

    // shutdown flag
    std::string sd = core.handleLine("{\"op\":\"shutdown\"}");
    check(boolOf(sd, "ok") && core.stopping(), "shutdown sets stopping");
    core.shutdown();

    // persistence across restart
    DaemonCore core2;
    check(core2.init(cfg.string(), err), "reload persisted config");
    std::string cg4 = core2.handleLine("{\"op\":\"config.get\"}");
    check(intOf(cg4, "rev") == 6, "persisted rev == 6");
    check(strOf(cg4, "chinaDns") == "223.5.5.5" && strOf(cg4, "trustDns") == "dns.example:853",
          "persisted dns survives restart");
    check(cg4.find("\"package\":\"com.c\"") != std::string::npos && cg4.find("\"user\":10") != std::string::npos,
          "persisted selected survives restart");
    core2.shutdown();

    // corrupt config is fail-closed
    const std::filesystem::path badCfg = tmpDir / "bad.json";
    {
        std::ofstream o(badCfg.string(), std::ios::binary | std::ios::trunc);
        o << "{not valid json";
    }
    DaemonCore core3;
    std::string err3;
    check(!core3.init(badCfg.string(), err3), "corrupt config fails init (fail-closed)");

    // persistence failure keeps state unchanged
    const std::filesystem::path noDir = tmpDir / "no_such_dir" / "config.json";
    DaemonCore core4;
    std::string err4;
    check(core4.init(noDir.string(), err4), "nonexistent parent + no file loads as default");
    std::string pf = core4.handleLine(mkSetBool("enabled", true, 0, "op-00000030"));
    check(strOf(pf, "code") == "persist_failed", "persist failure reported");
    check(intOf(core4.handleLine("{\"op\":\"config.get\"}"), "rev") == 0, "persist failure leaves rev 0");
    check(!boolOf(core4.handleLine("{\"op\":\"config.get\"}"), "enabled", true),
          "persist failure leaves state unchanged");
    core4.shutdown();
}

// 面板新增后端能力测试：apps.list（packages.list + 多用户）、logs/logs.clear、backup/restore
void testAppsLogsBackup(const std::filesystem::path& tmpDir) {
    namespace fs = std::filesystem;
    const fs::path sys = tmpDir / "sys";
    std::error_code ec;
    fs::create_directories(sys / "data" / "system", ec);
    fs::create_directories(sys / "data" / "user" / "0", ec);
    fs::create_directories(sys / "data" / "user" / "10", ec);
    {
        std::ofstream f((sys / "data" / "system" / "packages.list").string(),
                        std::ios::binary | std::ios::trunc);
        f << "com.example.alpha 10050 0 /data/user/0/com.example.alpha default:targetSdkVersion=30 3003,1028 0 1 0 0\n";
        f << "com.example.beta 10051 0 /data/user/0/com.example.beta default:targetSdkVersion=30 3003,1028 0 1 0 0\n";
        f << "android 1000 system /system android 0 1 0 0\n";
        f << "garbage line only\n";
    }
    const fs::path cfg = tmpDir / "cfg_sys.json";
    std::error_code rmec;
    fs::remove_all(tmpDir / "backup", rmec);

    DaemonCore core;
    core.setSysRoot(sys.string());
    std::string err;
    check(core.init(cfg.string(), err), "apps: init with sysroot");

    std::string al = core.handleLine("{\"op\":\"apps.list\"}");
    check(boolOf(al, "ok"), "apps.list ok");
    check(al.find("com.example.alpha") != std::string::npos, "apps.list has alpha");
    check(al.find("\"package\":\"com.example.alpha\",\"user\":0,\"uid\":10050") != std::string::npos,
          "apps.list alpha user0 uid 10050");
    check(al.find("\"package\":\"com.example.alpha\",\"user\":10,\"uid\":1010050") != std::string::npos,
          "apps.list alpha user10 uid 1000050");
    check(al.find("\"package\":\"android\"") == std::string::npos,
          "apps.list excludes shared system uid 1000");
    check(al.find("\"desired\":false") != std::string::npos, "apps.list unselected by default");

    std::string s1 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"selected\",\"value\":[{\"package\":\"com.example.beta\",\"user\":0,\"pinnedExit\":\"\"}],\"expectedRevision\":0,\"opId\":\"apps-op-0001\"}");
    check(boolOf(s1, "ok"), "apps: select beta rev0");
    std::string al2 = core.handleLine("{\"op\":\"apps.list\"}");
    check(al2.find("\"package\":\"com.example.beta\",\"user\":0,\"uid\":10051,\"selected\":true") != std::string::npos,
          "apps.list marks selected user0 beta");
    check(al2.find("\"package\":\"com.example.beta\",\"user\":10,\"uid\":1010051,\"selected\":false") != std::string::npos,
          "apps.list keeps user10 beta unselected");

    // apps.list 分页（offset/limit/total/hasMore）——UI 分块加载避免超大响应
    {
        std::string pg1 = core.handleLine("{\"op\":\"apps.list\",\"offset\":0,\"limit\":2}");
        check(boolOf(pg1, "ok") && intOf(pg1, "offset") == 0 && intOf(pg1, "limit") == 2,
              "apps paged first page ok");
        const long long total = intOf(pg1, "total");
        check(total >= 4, "apps paged total counts all entries");
        check(boolOf(pg1, "hasMore") && boolOf(pg1, "truncated"), "apps paged first page hasMore=true");
        std::string concat;
        for (long long off = 0; off < total; off += 2) {
            const std::string rq = "{\"op\":\"apps.list\",\"offset\":" + std::to_string(off) +
                                   ",\"limit\":2}";
            const std::string pr = core.handleLine(rq);
            concat += pr;
        }
        check(concat.find("com.example.alpha") != std::string::npos &&
              concat.find("com.example.beta") != std::string::npos,
              "apps paged concat covers all entries");
        std::string lastPg = core.handleLine("{\"op\":\"apps.list\",\"offset\":" +
                                             std::to_string(total > 0 ? total - 1 : 0) +
                                             ",\"limit\":2}");
        check(boolOf(lastPg, "ok") && !boolOf(lastPg, "hasMore", true) &&
              !boolOf(lastPg, "truncated", true) && intOf(lastPg, "total") == total,
              "apps paged last page hasMore=false");
        check(strOf(core.handleLine("{\"op\":\"apps.list\",\"offset\":-1}"), "code") == "invalid_arg",
              "apps.list negative offset rejected");
        check(strOf(core.handleLine("{\"op\":\"apps.list\",\"limit\":9999}"), "code") == "invalid_arg",
              "apps.list oversize limit rejected");
        check(strOf(core.handleLine("{\"op\":\"apps.list\",\"bogus\":1}"), "code") == "unknown_field",
              "apps.list unknown field rejected");
        // 旧客户端不带参数仍返回全量（向后兼容）
        check(!boolOf(al, "hasMore", true) && intOf(al, "offset") == 0 && intOf(al, "total") == total,
              "apps.list full response keeps compat fields");
    }

    // logs
    std::string lg = core.handleLine("{\"op\":\"logs\"}");
    check(boolOf(lg, "ok"), "logs ok");
    check(lg.find("core init") != std::string::npos, "logs contains core init");
    check(lg.find("config_updated") != std::string::npos, "logs contains config_updated");
    std::string lc = core.handleLine("{\"op\":\"logs.clear\",\"opId\":\"apps-op-0002-logs\"}");
    check(boolOf(lc, "ok") && strOf(lc, "code") == "logs_cleared", "logs.clear ok");
    check(intOf(core.handleLine("{\"op\":\"logs\"}"), "count", -1) == 0, "logs cleared to 0");

    // backup
    std::string bk = core.handleLine("{\"op\":\"backup\",\"opId\":\"apps-op-0003-backup\"}");
    check(boolOf(bk, "ok") && strOf(bk, "code") == "backup_created", "backup ok");
    const fs::path bdir = tmpDir / "backup";
    int bcount = 0;
    {
        std::error_code e2;
        for (auto& e : fs::directory_iterator(bdir, e2)) { (void)e; ++bcount; }
    }
    check(bcount == 1, "backup file created");

    std::string rp = core.handleLine("{\"op\":\"restore.preview\"}");
    check(boolOf(rp, "ok") && boolOf(rp, "found") && boolOf(rp, "valid"), "restore.preview found+valid");
    check(!boolOf(rp, "differs", true) && intOf(rp, "currentRev", -1) == 1 &&
          intOf(rp, "selectedCount", -1) == 1,
          "restore.preview differs=false currentRev=1 selectedCount=1");

    std::string c2 = core.handleLine(mkSetBool("enabled", true, 1, "apps-op-0004"));
    check(boolOf(c2, "ok"), "apps: change enabled rev1 -> rev2");
    std::string rp2 = core.handleLine("{\"op\":\"restore.preview\"}");
    check(boolOf(rp2, "differs") && intOf(rp2, "currentRev", -1) == 2,
          "restore.preview differs=true currentRev=2");

    std::string rs = core.handleLine("{\"op\":\"restore\",\"expectedRevision\":1,\"opId\":\"apps-op-0005-restore\"}");
    check(strOf(rs, "code") == "stale_revision" && intOf(rs, "currentRev", -1) == 2, "restore stale_revision");

    std::string ro = core.handleLine("{\"op\":\"restore\",\"expectedRevision\":2,\"opId\":\"apps-op-0006-restore\"}");
    check(boolOf(ro, "ok") && strOf(ro, "code") == "restored" && intOf(ro, "desiredRevision", -1) == 3,
          "restore ok -> rev 3");
    std::string cg = core.handleLine("{\"op\":\"config.get\"}");
    check(intOf(cg, "rev", -1) == 3 && !boolOf(cg, "enabled", true), "restored config enabled=false rev=3");
    check(cg.find("com.example.beta") != std::string::npos, "restored config includes beta");

    // 无 packages.list 的隔离根 → apps_unavailable（UI 会降级为仅显示已选）
    DaemonCore core2;
    core2.setSysRoot((tmpDir / "nosys").string());
    const fs::path cfg2 = tmpDir / "cfg_nosys.json";
    check(core2.init(cfg2.string(), err), "init2 ok");
    std::string al3 = core2.handleLine("{\"op\":\"apps.list\"}");
    check(!boolOf(al3, "ok", true) && strOf(al3, "code") == "apps_unavailable",
          "apps.list unavailable when packages.list missing");
    core2.shutdown();
    core.shutdown();

    // 回归：空 DNS 默认配置持久化后重启必须能加载（曾因 validDnsToken 拒空而 fail-closed）
    {
        const fs::path cfgR = tmpDir / "cfg_regress.json";
        DaemonCore cA;
        check(cA.init(cfgR.string(), err), "regress init A");
        check(boolOf(cA.handleLine(mkSetBool("enabled", true, 0, "regress-op-0001")), "ok"),
              "regress set enabled (dns empty)");
        cA.shutdown();
        DaemonCore cB;
        check(cB.init(cfgR.string(), err), "regress reload fresh empty-dns config OK");
        check(boolOf(cB.handleLine("{\"op\":\"config.get\"}"), "enabled"),
              "regress reload keeps enabled=true");
        cB.shutdown();
    }
}

// DNS 防泄露（系统 Private DNS/DoT）配置校验 + 持久化 + 旧配置兼容 + fail-closed
void testDnsGuard(const std::filesystem::path& tmpDir) {
    const std::filesystem::path root = tmpDir / "guard_root";
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    const std::filesystem::path cfg = root / "config.json";
    std::string err;
    DaemonCore core;
    check(core.init(cfg.string(), err), "guard init");

    std::string cg0 = core.handleLine("{\"op\":\"config.get\"}");
    check(!boolOf(cg0, "dnsGuard", true) && strOf(cg0, "dnsGuardHost").empty(),
          "default dnsGuard off/empty");
    std::string gget0 = core.handleLine("{\"op\":\"dns.guard.get\"}");
    check(boolOf(gget0, "ok"), "dns.guard.get ok");

    // 启用但无 host → 拒绝
    std::string gBad = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":true,\"expectedRevision\":0,\"opId\":\"guard-op-0001\"}");
    check(strOf(gBad, "code") == "invalid_arg", "enable dnsGuard without host rejected");

    // 非法 host：空格/特殊字符、IP、带端口、单标签
    std::string hBad = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":true,\"host\":\"bad host!\",\"expectedRevision\":0,\"opId\":\"guard-op-0002\"}");
    check(strOf(hBad, "code") == "invalid_arg", "invalid DoT host rejected");
    std::string hBad2 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":true,\"host\":\"223.5.5.5\",\"expectedRevision\":0,\"opId\":\"guard-op-0003\"}");
    check(strOf(hBad2, "code") == "invalid_arg", "IP instead of DoT hostname rejected");
    std::string hBad3 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":true,\"host\":\"dns.alidns.com:853\",\"expectedRevision\":0,\"opId\":\"guard-op-0004\"}");
    check(strOf(hBad3, "code") == "invalid_arg", "DoT host with port rejected");
    std::string hBad4 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":true,\"host\":\"localhost\",\"expectedRevision\":0,\"opId\":\"guard-op-0005\"}");
    check(strOf(hBad4, "code") == "invalid_arg", "single-label DoT host rejected");

    // 合法启用
    std::string gOk = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":true,\"host\":\"dns.alidns.com\",\"expectedRevision\":0,\"opId\":\"guard-op-0006\"}");
    check(boolOf(gOk, "ok") && strOf(gOk, "code") == "config_updated" && intOf(gOk, "desiredRevision") == 1,
          "enable dnsGuard -> rev 1");
    check(gOk.find("\"dnsGuard\":{") != std::string::npos, "config.set response carries dnsGuard stat");
    std::string cg1 = core.handleLine("{\"op\":\"config.get\"}");
    check(boolOf(cg1, "dnsGuard") && strOf(cg1, "dnsGuardHost") == "dns.alidns.com",
          "dnsGuard persisted in config.get");
    // 主机模拟：不触碰系统设置，active=false
    std::string st0 = core.handleLine("{\"op\":\"status\"}");
    check(st0.find("\"dns\":{\"proof\":\"Unknown\",\"guard\":{") != std::string::npos,
          "status carries dns.guard");
    check(st0.find("\"active\":false") != std::string::npos, "host simulation not active");
    // 打开 enabled → desired=true（但 host 模拟仍 active=false）
    std::string e1 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"enabled\",\"value\":true,\"expectedRevision\":1,\"opId\":\"guard-op-0007\"}");
    check(boolOf(e1, "ok") && intOf(e1, "desiredRevision") == 2, "enable module rev 2");
    std::string gs = core.handleLine("{\"op\":\"dns.guard.get\"}");
    check(gs.find("\"desired\":true") != std::string::npos &&
          gs.find("\"host\":\"dns.alidns.com\"") != std::string::npos,
          "dns.guard.get desired true host set");
    // 关闭模块 + 关闭 guard
    std::string e2 = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"enabled\",\"value\":false,\"expectedRevision\":2,\"opId\":\"guard-op-0008\"}");
    check(boolOf(e2, "ok") && intOf(e2, "desiredRevision") == 3, "disable module rev 3");
    std::string gOff = core.handleLine(
        "{\"op\":\"config.set\",\"field\":\"dnsGuard\",\"value\":false,\"expectedRevision\":3,\"opId\":\"guard-op-0009\"}");
    check(boolOf(gOff, "ok") && intOf(gOff, "desiredRevision") == 4, "disable dnsGuard rev 4");
    std::string cg2 = core.handleLine("{\"op\":\"config.get\"}");
    check(!boolOf(cg2, "dnsGuard", true) && strOf(cg2, "dnsGuardHost") == "dns.alidns.com",
          "disable keeps host for later re-enable");
    std::string gs2 = core.handleLine("{\"op\":\"dns.guard.get\"}");
    check(gs2.find("\"desired\":false") != std::string::npos, "dns.guard.get desired false after disable");
    core.shutdown();

    // 持久化 + 重载
    {
        DaemonCore c2;
        check(c2.init(cfg.string(), err), "guard reload");
        std::string cg3 = c2.handleLine("{\"op\":\"config.get\"}");
        check(intOf(cg3, "rev") == 4 && strOf(cg3, "dnsGuardHost") == "dns.alidns.com" &&
              !boolOf(cg3, "dnsGuard", true),
              "dnsGuard fields survive restart");
        c2.shutdown();
    }
    // 旧版配置（无 dnsGuard 字段）向后兼容
    {
        const std::filesystem::path legacy = root / "legacy.json";
        {
            std::ofstream o(legacy.string(), std::ios::binary | std::ios::trunc);
            o << "{\"rev\":7,\"enabled\":true,\"abroad\":false,\"ipv6Auto\":false,\"autoWifiCut\":false,"
                 "\"chinaDns\":\"223.5.5.5\",\"trustDns\":\"dns.example:853\",\"selected\":[]}";
        }
        DaemonCore c3;
        check(c3.init(legacy.string(), err), "legacy config without dnsGuard loads");
        std::string cg4 = c3.handleLine("{\"op\":\"config.get\"}");
        check(intOf(cg4, "rev") == 7 && !boolOf(cg4, "dnsGuard", true), "legacy defaults dnsGuard=false");
        c3.shutdown();
    }
    // 损坏的 dnsGuardHost 配置 → fail-closed
    {
        const std::filesystem::path broken = root / "broken_guard.json";
        {
            std::ofstream o(broken.string(), std::ios::binary | std::ios::trunc);
            o << "{\"rev\":1,\"enabled\":true,\"abroad\":false,\"ipv6Auto\":false,\"autoWifiCut\":false,"
                 "\"chinaDns\":\"\",\"trustDns\":\"\",\"dnsGuard\":true,\"dnsGuardHost\":\"bad host!\","
                 "\"selected\":[]}";
        }
        DaemonCore c4;
        check(!c4.init(broken.string(), err), "invalid dnsGuardHost fails closed");
    }
}

void testTrustedWifi(const std::filesystem::path& tmpDir) {
    std::string err;
    // 1) SSID 解析与匹配（纯函数）
    check(pdm::validSsid("机械汽修厂") && pdm::validSsid("xiuche 5G") && !pdm::validSsid("") &&
          !pdm::validSsid("a\nb"), "validSsid rules");
    check(pdm::parseSsidFromWifiStatus("Wifi is connected to \"xiuche\", foo") == "xiuche",
          "parse wifi status ssid");
    check(pdm::parseSsidFromDumpsys("x mWifiInfo SSID: xiuche, BSSID: aa") == "xiuche",
          "parse dumpsys ssid");
    check(pdm::parseSsidFromDumpsys("mWifiInfo SSID: \"my wifi\", BSSID: aa") == "my wifi",
          "parse dumpsys quoted ssid");
    const pdm::WifiObservation wo{true, "xiuche", "192.168.5.1", "wlan0", ""};
    check(pdm::wifiTrustedMatch({{"xiuche", "192.168.5.1", ""}}, wo), "wifi match ssid");
    check(pdm::wifiTrustedMatch({{"xiuche", "192.168.5.2", ""}}, wo), "wifi matches ssid regardless of dhcp gateway");
    check(pdm::wifiTrustedMatch({{"xiuche", "", ""}}, wo), "wifi match ssid-only entry");
    check(!pdm::wifiTrustedMatch({{"other", "", ""}}, wo), "wifi different ssid not trusted");
    const pdm::WifiObservation off{false, "", "", "", ""};
    check(!pdm::wifiTrustedMatch({{"xiuche", "", ""}}, off), "disconnected wifi not trusted");
    check(pdm::validIpv4Literal("192.168.5.2"), "validIpv4Literal accepts 192.168.5.2");
    check(!pdm::validIpv4Literal("192.168.5.999"), "validIpv4Literal rejects 999");
    check(!pdm::validIpv4Literal("192.168.05.2"), "validIpv4Literal rejects leading zero");
    check(!pdm::validIpv4Literal("192.168.5.2;id"), "validIpv4Literal rejects injection");
    {
        const std::vector<pdm::TrustedWifi> tw{{"xiuche", "192.168.5.1", "192.168.5.2"}};
        const pdm::TrustedWifi* hit = pdm::wifiTrustedEntry(tw, wo);
        check(hit != nullptr && hit->vpnGateway == "192.168.5.2", "wifiTrustedEntry returns bypass vpnGateway");
    }

    // 2) 持久化 + 取消标记 + opId 去重 + CAS
    const std::filesystem::path cfg = tmpDir / "wifi_cfg.json";
    {
        std::ofstream o(cfg.string(), std::ios::binary | std::ios::trunc);
        o << "{\"rev\":3,\"enabled\":false,\"abroad\":false,\"ipv6Auto\":false,\"autoWifiCut\":false,"
             "\"chinaDns\":\"\",\"trustDns\":\"\",\"dnsGuard\":false,\"dnsGuardHost\":\"\","
             "\"trustedWifi\":[{\"ssid\":\"机械汽修厂\",\"gateway\":\"192.168.1.1\"},{\"ssid\":\"xiuche\",\"gateway\":\"\"}],"
             "\"selected\":[]}";
    }
    DaemonCore c;
    check(c.init(cfg.string(), err), "trustedWifi config loads");
    std::string cg = c.handleLine("{\"op\":\"config.get\"}");
    check(intOf(cg, "rev") == 3, "trustedWifi rev 3 loaded");
    check(cg.find("\"ssid\":\"机械汽修厂\"") != std::string::npos &&
          cg.find("\"gateway\":\"192.168.1.1\"") != std::string::npos,
          "trustedWifi entries visible in config.get");
    std::string wl = c.handleLine("{\"op\":\"wifi.list\"}");
    check(boolOf(wl, "ok") && wl.find("\"trusted\":[{\"ssid\":\"机械汽修厂\"") != std::string::npos &&
          wl.find("\"xiuche\"") != std::string::npos, "wifi.list lists trusted entries");
    std::string u1 = c.handleLine("{\"op\":\"wifi.unmark\",\"index\":1,\"expectedRevision\":3,\"opId\":\"op-wifi-0001\"}");
    check(boolOf(u1, "ok") && strOf(u1, "code") == "config_updated" && intOf(u1, "desiredRevision") == 4,
          "wifi.unmark removes entry rev+1");
    std::string cg2 = c.handleLine("{\"op\":\"config.get\"}");
    check(cg2.find("\"xiuche\"") == std::string::npos && cg2.find("\"机械汽修厂\"") != std::string::npos,
          "unmarked entry gone, other kept");
    std::string u1r = c.handleLine("{\"op\":\"wifi.unmark\",\"index\":1,\"expectedRevision\":3,\"opId\":\"op-wifi-0001\"}");
    check(u1r == u1, "wifi.unmark opId replay returns cached response");
    std::string u2 = c.handleLine("{\"op\":\"wifi.unmark\",\"index\":0,\"expectedRevision\":3,\"opId\":\"op-wifi-0002\"}");
    check(strOf(u2, "code") == "stale_revision", "wifi.unmark stale revision");
    c.shutdown();
    // 重启后取消结果保留
    DaemonCore c2;
    check(c2.init(cfg.string(), err), "trustedWifi reload after unmark");
    std::string cg3 = c2.handleLine("{\"op\":\"config.get\"}");
    check(intOf(cg3, "rev") == 4 && cg3.find("\"xiuche\"") == std::string::npos,
          "unmark persisted across restart");
    c2.shutdown();

    // 3) 损坏/非法 trustedWifi fail-closed
    {
        const std::filesystem::path bad = tmpDir / "wifi_bad1.json";
        std::ofstream o(bad.string(), std::ios::binary | std::ios::trunc);
        o << "{\"rev\":1,\"enabled\":false,\"abroad\":false,\"ipv6Auto\":false,\"autoWifiCut\":false,"
             "\"chinaDns\":\"\",\"trustDns\":\"\",\"trustedWifi\":[{\"ssid\":\"ok\",\"gateway\":\"bad host\"}],"
             "\"selected\":[]}";
        o.close();
        DaemonCore c3;
        check(!c3.init(bad.string(), err), "invalid trustedWifi gateway fails closed");
    }
    {
        const std::filesystem::path bad = tmpDir / "wifi_bad2.json";
        std::ofstream o(bad.string(), std::ios::binary | std::ios::trunc);
        o << "{\"rev\":1,\"enabled\":false,\"abroad\":false,\"ipv6Auto\":false,\"autoWifiCut\":false,"
             "\"chinaDns\":\"\",\"trustDns\":\"\",\"trustedWifi\":[{\"ssid\":123}],"
             "\"selected\":[]}";
        o.close();
        DaemonCore c4;
        check(!c4.init(bad.string(), err), "invalid trustedWifi ssid type fails closed");
    }
    // 4) 旧配置（无 trustedWifi 字段）向后兼容
    {
        const std::filesystem::path old = tmpDir / "wifi_old.json";
        std::ofstream o(old.string(), std::ios::binary | std::ios::trunc);
        o << "{\"rev\":2,\"enabled\":false,\"abroad\":false,\"ipv6Auto\":false,\"autoWifiCut\":false,"
             "\"chinaDns\":\"\",\"trustDns\":\"\",\"selected\":[]}";
        o.close();
        DaemonCore c5;
        check(c5.init(old.string(), err), "legacy config without trustedWifi loads");
        std::string wl5 = c5.handleLine("{\"op\":\"wifi.list\"}");
        check(boolOf(wl5, "ok") && wl5.find("\"trusted\":[]") != std::string::npos,
              "legacy config trusted list empty");
        c5.shutdown();
    }
}

} // namespace

int main() {
    testJson();
    const std::filesystem::path tmpDir =
        std::filesystem::temp_directory_path() / ("pdm_v32_unit_" + std::to_string(PDM_GETPID()));
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);
    if (ec) {
        std::fprintf(stderr, "cannot create tmp dir: %s\n", ec.message().c_str());
        return 2;
    }
    testProtocol(tmpDir);
    testAppsLogsBackup(tmpDir);
    testDnsGuard(tmpDir);
    testTrustedWifi(tmpDir);
    std::filesystem::remove_all(tmpDir, ec);

    std::printf("PASS: %d checks\nFAIL: %d checks\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
