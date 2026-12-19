#pragma once
#include "pdm/transaction.hpp"

namespace pdm {
// Optional automation only. The adapter may use a documented, typed VPN
// control interface if it can prove compare-and-set/intent ownership.
// Never infer ownership merely because VPN happens to be stopped.
enum class VpnRun { Unknown, Running, Stopped };
enum class LeasePhase { None, StopPending, OwnedStopped, RestorePending };
enum class LinkAction { None, Stop, Restore, AwaitAck, DropLease, Unsupported };
struct VpnLease {
    LeasePhase phase = LeasePhase::None;
    std::string coreId, profileKey, prefsKey, operationId;
    std::uint64_t userIntentEpoch = 0;
};
struct LinkFacts {
    Epoch stamp{};
    VpnRun run = VpnRun::Unknown;
    bool trustedProfileActive = false;
    bool profileKnown = false;
    bool hardLossConfirmed = false; // actual loss, not an isolated raw event
    std::string profileKey, gatewayPathId;
    std::string coreId, prefsKey;
    std::uint64_t userIntentEpoch = 0;
    // Explicitly proves atomic documented control, precise external user intent
    // observation, and no change to other VPN settings. Unknown => no automation.
    Proof controlOwned = Proof::Unknown;
    Proof gatewaySafeAfterStop = Proof::Unknown;
    Proof protectedGuardIndependent = Proof::Unknown;
    Proof directUnaffected = Proof::Unknown;
    Proof userWantsRunning = Proof::Unknown;
    // True only for a fresh verified notification, not a stale cached status.
    Proof vpnStateFresh = Proof::Unknown;
};
struct LinkDecision { LinkAction action; std::string reason; };
// Acknowledged durable lease is required: external command cannot be run based
// on Stop/Restore alone. Before calling it, persist pending lease + operation ID
// and recheck token, profile, VPN preference and user-intent epoch.
LinkDecision decideVpnLink(const Config&,const Plan& verifiedApplied,bool appliedVerified,
                           const LinkFacts&,const VpnLease&);
// Create pending lease from a current Stop/Restore decision. No external writes.
std::optional<VpnLease> pendingVpnLease(const Config&,const Plan&,bool appliedVerified,
                                       const LinkFacts&,const VpnLease&,std::string operationId);
// ACK must be correlated with the command, actual VPN state and unchanged
// user-intent epoch. On unknown/failed result keep pending lease for reconciliation.
std::optional<VpnLease> acknowledgeVpnLease(const VpnLease&,const LinkFacts&,const std::string& operationId,
                                           Proof commandAttributed);
}

namespace pdm {
// Adapter owns a dedicated journal and a documented VPN control mechanism.
// PrefsKey must exclude the managed running bit but fingerprint all other
// settings; userIntentEpoch must separate manual intent from module action.
enum class LinkDelivery { Accepted, NotSent, Unknown };
class VpnLinkBackend {
public:
    virtual ~VpnLinkBackend()=default;
    virtual std::optional<VpnLease> loadLease()=0;
    // CAS expected durable lease -> next; fsync before returning true.
    virtual bool storeLease(const VpnLease& expected,const VpnLease& next)=0;
    // Explicitly disable autoWifiCut and drop the lease atomically if the
    // external user changes intent or starts VPN themselves. Do not recut.
    virtual bool suppressAndDrop(const VpnLease& expected,const Current&)=0;
    // Check token + current user-intent epoch, core, prefs and exact state
    // immediately at control boundary. Never shell-eval error text. No retry.
    virtual LinkDelivery issue(LinkAction,const VpnLease&,const Current&)=0;
};
struct LinkResult { LinkAction decision; LinkDelivery delivery; std::string reason; };
class VpnLinkController {
public:
    explicit VpnLinkController(VpnLinkBackend& backend):backend_(backend){}
    // Must run in the same single-writer coordinator as network transaction.
    LinkResult run(const Config&,const Plan&,bool appliedVerified,const LinkFacts&,
                   const std::string& operationId,const Current&);
    bool ack(const LinkFacts&,const std::string& operationId,Proof attributed,const Current&);
private:
    VpnLinkBackend& backend_;
};
}
