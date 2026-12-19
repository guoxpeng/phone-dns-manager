#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace pdm {
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using Uid = std::uint32_t;

enum class Mode { Off, Bypass, On };
enum class Proof { Unknown, Denied, Verified };
enum class IdentityKind { Ordinary, Excluded, Unknown };
enum class PathKind { PhoneVpn, TrustedGateway };
enum class Decision { Direct, Protected, Block, Unknown };
enum class Reason {
    None, IdentityUnknown, SharedUidConflict, ConflictingConfig,
    Lockdown, CapabilitiesMissing, DirectUnverified, NoSafePath,
    PinnedExitUnavailable, InvalidFacts
};

struct AppId {
    std::string package;
    std::uint32_t user = 0;
    bool operator<(const AppId& b) const;
    bool operator==(const AppId& b) const;
};
struct Selected {
    AppId app;
    std::string pinnedExit;  // stable authorized exit identity, empty = ordinary VPN
    bool operator==(const Selected& b) const;
};
struct Config {
    std::uint64_t rev = 0;
    bool enabled = false;
    bool abroad = false;
    bool ipv6Auto = true;
    bool autoWifiCut = false; // explicit opt-in; separate external VPN control lease
    std::vector<Selected> selected;
};
// A fact adapter must advance epochs ONLY on semantic changes; every proof
// must come from the same observed context as its stamp, never from config.
struct Epoch {
    std::uint64_t identity = 0, network = 0, capability = 0;
    bool operator==(const Epoch& b) const;
};
struct Capabilities {
    Epoch stamp{};
    Proof identityLifecycle = Proof::Unknown;
    Proof ownedObjects = Proof::Unknown;
    Proof routeTerminal4 = Proof::Unknown;
    Proof routeTerminal6 = Proof::Unknown;
    Proof outputGuard4 = Proof::Unknown;
    Proof outputGuard6 = Proof::Unknown;
    Proof dnsOrigin = Proof::Unknown;   // includes platform DNSResolver origin
    Proof dnsBlock = Proof::Unknown;    // denial of all attributable DNS on lost path
    Proof pinnedContinuity = Proof::Unknown;
    Proof directIsolation = Proof::Unknown;
    // lockdown must be explicitly observed inactive/compatible (Verified).
    Proof platformPolicyCompatible = Proof::Unknown;
};
struct AppFact {
    AppId app;
    Uid uid = 0;
    IdentityKind kind = IdentityKind::Unknown;
    Proof attributable = Proof::Unknown; // includes supported delegated/isolated identity
    std::string instanceKey; // verified install/user/UID incarnation, not only package
};
struct DirectFact {
    Uid uid = 0;
    Epoch stamp{};
    Proof localV4 = Proof::Unknown;
    Proof localV6 = Proof::Unknown;
    Proof nativeDns = Proof::Unknown;
    // Can be true only after evidence shows native path already correct.
    bool needsRules = false;
    std::string networkKey;
};
struct DnsFact {
    Proof originIsolated = Proof::Unknown;
    Proof samePath = Proof::Unknown;
    Proof tlsVerified = Proof::Unknown;
    Proof bootstrapSafe = Proof::Unknown;
    Proof v4Transport = Proof::Unknown;
    Proof exclusiveListener = Proof::Unknown;
    std::string channelKey;  // identity + bindings/upstream/transport epoch
    bool reuseVpnResolver = false;
};
struct PathFact {
    std::string id;               // stable path identity within its lifetime
    PathKind kind = PathKind::PhoneVpn;
    std::string networkKey;       // exact netId/ifindex/next-hop/binding signature
    std::string exitId;           // stable VPN exit identity, not display name
    Epoch stamp{};
    Proof authorized = Proof::Unknown;
    Proof routeV4 = Proof::Unknown;
    Proof routeV6 = Proof::Unknown;
    Proof boundGuardV4 = Proof::Unknown;
    Proof boundGuardV6 = Proof::Unknown;
    Proof upstreamNoFallback = Proof::Unknown;  // also router-side guarantee
    Proof gatewayIdentity = Proof::Unknown;
    Proof gatewayV6Authorized = Proof::Unknown;
    DnsFact dns;
};
struct Facts {
    Epoch epoch{};
    Capabilities cap;
    bool identitySnapshotComplete = false;
    bool eventSourcesHealthy = false;
    std::vector<AppFact> apps;
    std::vector<DirectFact> direct;
    std::vector<PathFact> paths;
};
// This is a REQUESTED policy. Block is not an assertion that packets are blocked.
// Only a successful backend readback for the current token can publish status.
struct Entry {
    Uid uid = 0;
    std::vector<AppId> apps;
    std::vector<std::string> instanceKeys; // sorted with apps, detect UID reuse
    bool selected = false;
    Decision decision = Decision::Unknown;
    Reason reason = Reason::None;
    bool v4 = false, v6 = false;
    bool nativeDns = false, needsRules = false;
    PathKind pathKind = PathKind::PhoneVpn;
    std::string pathId, networkKey, exitId, dnsChannel;
    bool reuseVpnResolver = false;
    bool operator==(const Entry& b) const;
};
struct Issue {
    AppId app;
    Reason reason = Reason::IdentityUnknown;
    bool operator==(const Issue& b) const;
};
struct Plan {
    Mode mode = Mode::Off;
    std::uint64_t rev = 0;
    Epoch epoch{};
    std::vector<Entry> entries;  // sorted by uid; EXCLUDED not modified
    std::vector<Issue> issues;    // selected identity not safely resolvable, etc.
};
// Pure, deterministic; no access to network or environment.
Plan decide(const Config& config, const Facts& facts);
bool sameDataplane(const Plan& a, const Plan& b);
bool hasUnknown(const Plan& p);
bool needsProtection(const Entry& e);
// Conservative affected-group diff (sorted UIDs) and unique DNS channel sets.
struct Delta {
    std::vector<Uid> affected;
    std::vector<std::string> startDns, stopDns;
    bool modeChanged = false;
    bool empty() const;
};
Delta diff(const Plan& oldPlan, const Plan& newPlan);

enum Dirty : std::uint32_t {
    None = 0, Network = 1u << 0, Vpn = 1u << 1, Identity = 1u << 2,
    Configuration = 1u << 3, Dns = 1u << 4, Integrity = 1u << 5,
    SourceLoss = 1u << 6, HardLoss = 1u << 7, Manual = 1u << 8,
    Power = 1u << 9, All = (1u << 10) - 1
};
using Mask = std::uint32_t;
struct Work { std::uint64_t token; Mask dirty; };
// One active worker, at most one aggregated batch; real wait blocks indefinitely
// until an event or this batch's deadline. No periodic wakeups.
class Scheduler {
public:
    bool submit(Mask dirty, Time now = Clock::now());
    std::optional<Work> takeReady(Time now);
    std::optional<Work> waitTake(); // blocking production entry
    void finish(std::uint64_t token);
    bool current(std::uint64_t token) const;
    bool latest(std::uint64_t token) const;
    // Atomic in-memory publication relative to submit; callback MUST be bounded
    // and MUST NOT call this scheduler or platform code.
    bool publishCurrent(std::uint64_t token,const std::function<void()>& publish);
    void stop(); // invalidates active worker, wakes waiter
private:
    std::optional<Work> takeLocked(Time now);
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::uint64_t generation_ = 0, active_ = 0;
    Mask pending_ = 0, activeDirty_ = 0;
    Time first_{}, due_{};
    bool stopped_ = false, urgent_ = false;
};
// A single failure episode, NOT "retry on every raw event". Caller creates a
// budget per bounded resource group. Advance only for a verified new context,
// verified recovery, or distinct explicit manual operation. Monotonic serials.
class FaultBudget {
public:
    bool advance(std::uint64_t contextEpoch, std::uint64_t recoverySerial,
                 std::uint64_t manualSerial);
    bool attempt(Time now);
    void latch() { latched_ = true; }
    unsigned used() const { return used_; }
    bool latched() const { return latched_; }
    std::optional<Time> deadline() const { return deadline_; }
private:
    std::uint64_t context_ = 0, recovery_ = 0, manual_ = 0;
    unsigned used_ = 0;
    bool initialized_ = false, latched_ = false;
    std::optional<Time> deadline_;
};
} // namespace pdm
