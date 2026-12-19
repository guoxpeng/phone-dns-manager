#include "pdm/vpn_link.hpp"
#include <algorithm>

namespace pdm {
namespace {
bool yes(Proof p) { return p==Proof::Verified; }
LinkDecision d(LinkAction action,const char* why) { return {action,why}; }
bool controllable(const LinkFacts& f) {
    return yes(f.controlOwned) && yes(f.vpnStateFresh) && !f.coreId.empty() &&
           !f.prefsKey.empty() && f.userIntentEpoch!=0 && f.run!=VpnRun::Unknown;
}
bool matches(const VpnLease& l,const LinkFacts& f) {
    return l.coreId==f.coreId && l.prefsKey==f.prefsKey && l.userIntentEpoch==f.userIntentEpoch;
}
bool safeToStop(const Config& c,const Plan& p,bool verified,const LinkFacts& f) {
    if (!c.enabled || c.abroad || !c.autoWifiCut || !verified || p.mode!=Mode::On ||
        p.rev!=c.rev || !(p.epoch==f.stamp) || hasUnknown(p) || !f.profileKnown ||
        !f.trustedProfileActive || f.profileKey.empty() || f.gatewayPathId.empty() ||
        !yes(f.gatewaySafeAfterStop) || !yes(f.protectedGuardIndependent) || !yes(f.directUnaffected))
        return false;
    // Do not interrupt an in-use pinned phone VPN or any protected flow using
    // a path other than the verified gateway.
    for (const auto& s:c.selected) if (!s.pinnedExit.empty()) return false;
    for (const auto& e:p.entries) if (e.selected) {
        if (e.decision!=Decision::Protected || e.pathKind!=PathKind::TrustedGateway || e.pathId!=f.gatewayPathId || !e.v4 || e.dnsChannel.empty()) return false;
    }
    return true;
}
}
LinkDecision decideVpnLink(const Config& c,const Plan& p,bool verified,const LinkFacts& f,const VpnLease& l) {
    if (l.phase!=LeasePhase::None) {
        if (!controllable(f)) return d(LinkAction::Unsupported,"cannot verify VPN control ownership; retain journal, no command");
        if (!matches(l,f)) return d(LinkAction::DropLease,"external user intent/settings changed; never override");
        if (l.phase==LeasePhase::StopPending || l.phase==LeasePhase::RestorePending)
            return d(LinkAction::AwaitAck,"pending command requires correlated state/ownership evidence");
        if (f.run==VpnRun::Running) return d(LinkAction::DropLease,"VPN independently restored; suppress recut until fresh approval");
        if (f.userWantsRunning==Proof::Unknown) return d(LinkAction::Unsupported,"original user intent unavailable; retain lease");
        if (f.userWantsRunning==Proof::Denied) return d(LinkAction::DropLease,"user no longer wants running VPN");
        const bool left=f.profileKnown && (!f.trustedProfileActive || l.profileKey!=f.profileKey);
        const bool failed=f.hardLossConfirmed || f.gatewaySafeAfterStop==Proof::Denied ||
                          f.protectedGuardIndependent==Proof::Denied || f.directUnaffected==Proof::Denied;
        const bool pinRequested=std::any_of(c.selected.begin(),c.selected.end(),
                                            [](const Selected& s){return !s.pinnedExit.empty();});
        // Do not bounce VPN on a transient unverified snapshot. The existing
        // data-plane guard must already cover real loss while events settle.
        const bool incompatibleEntry=std::any_of(p.entries.begin(),p.entries.end(),[&](const Entry& e){
            return e.selected && (e.decision!=Decision::Protected || e.pathKind!=PathKind::TrustedGateway || e.pathId!=f.gatewayPathId);
        });
        const bool planIncompatible=verified && p.rev==c.rev && p.epoch==f.stamp &&
                                    f.profileKnown && incompatibleEntry;
        if (!c.enabled || c.abroad || !c.autoWifiCut || left || failed || pinRequested || planIncompatible)
            return d(LinkAction::Restore,"restore only previously owned interruption with unchanged user intent");
        return d(LinkAction::None,"owned stopped state; await relevant confirmed changes");
    }
    if (!c.enabled || c.abroad || !c.autoWifiCut) return d(LinkAction::None,"automatic VPN cut disabled");
    if (!controllable(f)) return d(LinkAction::Unsupported,"VPN control capability unverified");
    if (f.run!=VpnRun::Running || !yes(f.userWantsRunning)) return d(LinkAction::None,"VPN not explicitly running by user intent");
    if (!safeToStop(c,p,verified,f)) return d(LinkAction::None,"no independently verified gateway plan");
    return d(LinkAction::Stop,"optional cut after verified independent gateway guard");
}
std::optional<VpnLease> pendingVpnLease(const Config& c,const Plan& p,bool verified,const LinkFacts& f,const VpnLease& l,std::string operationId) {
    const auto action=decideVpnLink(c,p,verified,f,l).action;
    if (!controllable(f) || !yes(f.userWantsRunning) || operationId.empty()) return std::nullopt;
    if (action==LinkAction::Stop && l.phase==LeasePhase::None && f.run==VpnRun::Running &&
        f.profileKnown && f.trustedProfileActive && !f.profileKey.empty() && yes(f.gatewaySafeAfterStop) &&
        yes(f.protectedGuardIndependent) && yes(f.directUnaffected)) {
        return VpnLease{LeasePhase::StopPending,f.coreId,f.profileKey,f.prefsKey,std::move(operationId),f.userIntentEpoch};
    }
    if (action==LinkAction::Restore && l.phase==LeasePhase::OwnedStopped && f.run==VpnRun::Stopped && matches(l,f)) {
        auto pending=l; pending.phase=LeasePhase::RestorePending; pending.operationId=std::move(operationId); return pending;
    }
    return std::nullopt;
}
std::optional<VpnLease> acknowledgeVpnLease(const VpnLease& l,const LinkFacts& f,const std::string& op,Proof attributed) {
    if (!controllable(f) || !matches(l,f) || l.operationId!=op || op.empty() || !yes(attributed)) return std::nullopt;
    if (l.phase==LeasePhase::StopPending && f.run==VpnRun::Stopped) {
        auto owned=l; owned.phase=LeasePhase::OwnedStopped; return owned;
    }
    if (l.phase==LeasePhase::RestorePending && f.run==VpnRun::Running) return VpnLease{};
    return std::nullopt;
}
}

namespace pdm {
LinkResult VpnLinkController::run(const Config& cfg,const Plan& plan,bool verified,const LinkFacts& f,
                                  const std::string& op,const Current& current) {
    if (!current || !current()) return {LinkAction::None,LinkDelivery::NotSent,"stale"};
    try {
        auto lease=backend_.loadLease();
        if (!lease) return {LinkAction::Unsupported,LinkDelivery::NotSent,"lease read/ownership unavailable"};
        auto d=decideVpnLink(cfg,plan,verified,f,*lease);
        if (d.action==LinkAction::DropLease) {
            const bool ok=current() && backend_.suppressAndDrop(*lease,current);
            return {ok?d.action:LinkAction::Unsupported,LinkDelivery::NotSent,ok?d.reason:"suppression journal failed"};
        }
        if (d.action!=LinkAction::Stop && d.action!=LinkAction::Restore)
            return {d.action,LinkDelivery::NotSent,d.reason};
        auto pending=pendingVpnLease(cfg,plan,verified,f,*lease,op);
        if (!pending || !current() || !backend_.storeLease(*lease,*pending))
            return {LinkAction::Unsupported,LinkDelivery::NotSent,"pending lease not durably recorded"};
        if (!current()) {
            // No command was attempted. Restore metadata via exact CAS only.
            const bool reverted=backend_.storeLease(*pending,*lease);
            return {d.action,LinkDelivery::NotSent,reverted?"superseded before command":"pending journal requires reconciliation"};
        }
        const auto delivery=backend_.issue(d.action,*pending,current);
        // Never repeat when outcome unknown. A pending command needs a
        // correlated actual-state notification and ownership evidence.
        if (delivery==LinkDelivery::NotSent) {
            // Retain pending journal as a latch. An explicit manual recovery
            // may clear it only after proving the command was never emitted.
            return {d.action,delivery,"command not sent; latched until verified manual reconciliation"};
        }
        return {d.action,delivery,d.reason};
    } catch (...) {
        return {LinkAction::Unsupported,LinkDelivery::Unknown,"outcome unknown; reconcile journal, never repeat blindly"};
    }
}
bool VpnLinkController::ack(const LinkFacts& f,const std::string& op,Proof attributed,const Current& current) {
    if (!current || !current()) return false;
    try {
        auto lease=backend_.loadLease();
        if (!lease) return false;
        auto next=acknowledgeVpnLease(*lease,f,op,attributed);
        return next && current() && backend_.storeLease(*lease,*next);
    } catch (...) {return false;}
}
}
