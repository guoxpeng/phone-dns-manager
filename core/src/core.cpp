#include "pdm/core.hpp"
#include <algorithm>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <tuple>

namespace pdm {
bool AppId::operator<(const AppId& b) const { return std::tie(package,user)<std::tie(b.package,b.user); }
bool AppId::operator==(const AppId& b) const { return package==b.package && user==b.user; }
bool Selected::operator==(const Selected& b) const { return app==b.app && pinnedExit==b.pinnedExit; }
bool Epoch::operator==(const Epoch& b) const { return std::tie(identity,network,capability)==std::tie(b.identity,b.network,b.capability); }
bool Entry::operator==(const Entry& b) const {
    return std::tie(uid,apps,instanceKeys,selected,decision,reason,v4,v6,nativeDns,needsRules,pathKind,pathId,networkKey,exitId,dnsChannel,reuseVpnResolver)==
           std::tie(b.uid,b.apps,b.instanceKeys,b.selected,b.decision,b.reason,b.v4,b.v6,b.nativeDns,b.needsRules,b.pathKind,b.pathId,b.networkKey,b.exitId,b.dnsChannel,b.reuseVpnResolver);
}
bool Issue::operator==(const Issue& b) const { return app==b.app && reason==b.reason; }
namespace {
bool yes(Proof p) { return p==Proof::Verified; }
bool verified(std::initializer_list<Proof> ps) { return std::all_of(ps.begin(),ps.end(),yes); }
bool sameEpoch(const Facts& f) {
    return f.epoch.identity!=0 && f.epoch.network!=0 && f.epoch.capability!=0 && f.cap.stamp==f.epoch;
}
bool protectCap(const Facts& f) {
    const auto& c=f.cap;
    return f.identitySnapshotComplete && sameEpoch(f) &&
        verified({c.identityLifecycle,c.ownedObjects,c.routeTerminal4,c.routeTerminal6,
                  c.outputGuard4,c.outputGuard6,c.dnsOrigin,c.dnsBlock,c.platformPolicyCompatible});
}
bool directCap(const Facts& f) {
    const auto& c=f.cap;
    return f.identitySnapshotComplete && f.eventSourcesHealthy && sameEpoch(f) &&
        verified({c.identityLifecycle,c.ownedObjects,c.directIsolation,c.platformPolicyCompatible});
}
bool pathSafe(const PathFact& p,const Facts& f,const std::string& pin) {
    const auto& d=p.dns;
    if (!f.eventSourcesHealthy || !(p.stamp==f.epoch) || p.id.empty() || p.networkKey.empty() || d.channelKey.empty()) return false;
    if (!verified({p.authorized,p.routeV4,p.boundGuardV4,p.upstreamNoFallback,
                   d.originIsolated,d.samePath,d.tlsVerified,d.bootstrapSafe,d.v4Transport,d.exclusiveListener})) return false;
    if (p.kind==PathKind::TrustedGateway && !yes(p.gatewayIdentity)) return false;
    if (!pin.empty() && (p.kind!=PathKind::PhoneVpn || p.exitId!=pin || !yes(f.cap.pinnedContinuity))) return false;
    return true;
}
Entry unknown(Uid uid,std::vector<AppId> apps,Reason r) {
    Entry e; e.uid=uid; e.apps=std::move(apps); e.reason=r; return e;
}
void addIssue(Plan& plan,const AppId& app,Reason reason) { plan.issues.push_back({app,reason}); }
void canonicalize(Plan& plan) {
    std::sort(plan.issues.begin(),plan.issues.end(),[](const Issue& a,const Issue& b) {
        return std::tie(a.app,a.reason)<std::tie(b.app,b.reason);
    });
    plan.issues.erase(std::unique(plan.issues.begin(),plan.issues.end()),plan.issues.end());
}
} // namespace

Plan decide(const Config& cfg,const Facts& f) {
    Plan result; result.rev=cfg.rev; result.epoch=f.epoch;
    result.mode=!cfg.enabled?Mode::Off:cfg.abroad?Mode::Bypass:Mode::On;
    if (result.mode!=Mode::On) return result; // OFF wins, no latent app exceptions
    if (!f.identitySnapshotComplete || !sameEpoch(f) || !f.eventSourcesHealthy)
        addIssue(result,AppId{},Reason::InvalidFacts);
    std::map<AppId,std::string> selections;
    std::set<AppId> invalidSelection;
    for (const auto& s:cfg.selected) {
        auto [it,inserted]=selections.emplace(s.app,s.pinnedExit);
        if (!inserted && it->second!=s.pinnedExit) invalidSelection.insert(s.app);
    }
    std::map<Uid,std::vector<const AppFact*>> byUid;
    std::map<AppId,std::size_t> seen;
    for (const auto& a:f.apps) { ++seen[a.app]; byUid[a.uid].push_back(&a); }
    for (const auto& [app,pin]:selections) {
        (void)pin;
        if (seen[app]!=1) addIssue(result,app,Reason::IdentityUnknown);
        if (invalidSelection.count(app)) addIssue(result,app,Reason::ConflictingConfig);
    }
    // Duplicate route identities or accidentally shared channels between distinct
    // paths cannot be trusted. Distinct groups may share DNS only on identical
    // proven route/binding + exit and channel.
    std::map<std::string,unsigned> pathIds;
    std::map<std::string,std::tuple<std::string,std::string,std::string,bool>> channels;
    std::set<std::string> badChannels;
    for (const auto& p:f.paths) {
        ++pathIds[p.id];
        auto key=std::make_tuple(p.id,p.networkKey,p.exitId,p.dns.reuseVpnResolver);
        auto [it,ok]=channels.emplace(p.dns.channelKey,key);
        if (!ok && it->second!=key) badChannels.insert(p.dns.channelKey);
    }
    std::vector<const PathFact*> candidates;
    for (const auto& p:f.paths)
        if (pathIds[p.id]==1 && !badChannels.count(p.dns.channelKey)) candidates.push_back(&p);
    std::sort(candidates.begin(),candidates.end(),[](const auto* a,const auto* b){
        // trusted gateway first, then phone VPN; stable tie-break
        return std::make_tuple(a->kind!=PathKind::TrustedGateway,a->id) <
               std::make_tuple(b->kind!=PathKind::TrustedGateway,b->id);
    });
    std::map<Uid,const DirectFact*> locals;
    std::set<Uid> dupLocal;
    for (const auto& d:f.direct) if (!locals.emplace(d.uid,&d).second) dupLocal.insert(d.uid);
    for (const auto& [uid,fs]:byUid) {
        std::vector<AppId> apps;
        std::map<AppId,std::string> instances;
        bool valid=uid>=10000, selected=false, unselected=false, excluded=false, ordinary=false;
        std::set<std::string> pins;
        bool configConflict=false;
        for (const auto* a:fs) {
            const auto sel=selections.find(a->app);
            const bool on=sel!=selections.end();
            selected |= on; unselected |= !on;
            excluded |= a->kind==IdentityKind::Excluded;
            ordinary |= a->kind==IdentityKind::Ordinary;
            if (on) pins.insert(sel->second);
            configConflict |= invalidSelection.count(a->app)>0;
            valid &= a->kind==IdentityKind::Ordinary && yes(a->attributable) && seen[a->app]==1 && !a->instanceKey.empty();
            instances[a->app]=a->instanceKey;
            apps.push_back(a->app);
        }
        std::sort(apps.begin(),apps.end());
        apps.erase(std::unique(apps.begin(),apps.end()),apps.end());
        if (excluded && !ordinary && !selected) continue;
        Reason issue=Reason::None;
        if (configConflict) issue=Reason::ConflictingConfig;
        else if (selected && (unselected || pins.size()!=1)) issue=Reason::SharedUidConflict;
        else if (!valid || !ordinary) issue=Reason::IdentityUnknown;
        if (issue!=Reason::None) {
            auto e=unknown(uid,apps,issue); e.selected=selected;
            result.entries.push_back(std::move(e));
            if (selected) for (const auto& app:apps) if (selections.count(app)) addIssue(result,app,issue);
            continue;
        }
        Entry e; e.uid=uid; e.apps=apps; e.selected=selected;
        for (const auto& a:apps) e.instanceKeys.push_back(instances.at(a));
        if (!selected) {
            const auto local=locals.find(uid);
            if (directCap(f) && local!=locals.end() && !dupLocal.count(uid)) {
                const auto& d=*local->second;
                if (d.stamp==f.epoch && !d.networkKey.empty() && yes(d.nativeDns) &&
                    (yes(d.localV4)||yes(d.localV6)) &&
                    d.localV4!=Proof::Unknown && d.localV6!=Proof::Unknown) {
                    e.decision=Decision::Direct; e.v4=yes(d.localV4); e.v6=yes(d.localV6);
                    e.nativeDns=true; e.needsRules=d.needsRules; e.networkKey=d.networkKey;
                } else e.reason=Reason::DirectUnverified;
            } else e.reason=(!yes(f.cap.platformPolicyCompatible)?Reason::Lockdown:Reason::DirectUnverified);
        } else if (!protectCap(f)) {
            e.reason=!yes(f.cap.platformPolicyCompatible)?Reason::Lockdown:Reason::CapabilitiesMissing;
        } else {
            const auto& pin=*pins.begin();
            const PathFact* chosen=nullptr;
            for (auto* p:candidates) if (pathSafe(*p,f,pin)) { chosen=p; break; }
            // A requested block is only published as blocked after kernel readback.
            if (!chosen) {
                e.decision=Decision::Block;
                e.reason=pin.empty()?Reason::NoSafePath:Reason::PinnedExitUnavailable;
            } else {
                e.decision=Decision::Protected; e.v4=true;
                e.v6=cfg.ipv6Auto && yes(chosen->routeV6) && yes(chosen->boundGuardV6) &&
                    (chosen->kind!=PathKind::TrustedGateway || yes(chosen->gatewayV6Authorized));
                e.pathKind=chosen->kind; e.pathId=chosen->id; e.networkKey=chosen->networkKey; e.exitId=chosen->exitId;
                e.dnsChannel=chosen->dns.channelKey; e.reuseVpnResolver=chosen->dns.reuseVpnResolver;
                // Protected DNS transport is IPv4-only by design in this core.
                // Actual DNS origin, binding/guard and v6 data need independent proof.
            }
        }
        result.entries.push_back(std::move(e));
    }
    canonicalize(result);
    return result;
}
bool needsProtection(const Entry& e) { return e.decision==Decision::Protected || e.decision==Decision::Block; }
bool hasUnknown(const Plan& p) {
    return !p.issues.empty() || std::any_of(p.entries.begin(),p.entries.end(),[](const Entry& e){return e.decision==Decision::Unknown;});
}
namespace {
bool equivalent(const Entry& a,const Entry& b) {
    // Reason changes only affect status. Identities are included to avoid UID reuse.
    return std::tie(a.uid,a.apps,a.instanceKeys,a.selected,a.decision,a.v4,a.v6,a.nativeDns,a.needsRules,a.pathKind,a.pathId,a.networkKey,a.exitId,a.dnsChannel,a.reuseVpnResolver)==
           std::tie(b.uid,b.apps,b.instanceKeys,b.selected,b.decision,b.v4,b.v6,b.nativeDns,b.needsRules,b.pathKind,b.pathId,b.networkKey,b.exitId,b.dnsChannel,b.reuseVpnResolver);
}
std::set<std::string> channelsFor(const Plan& p) {
    std::set<std::string> r;
    for (const auto& e:p.entries) if (e.decision==Decision::Protected && !e.dnsChannel.empty() && !e.reuseVpnResolver) r.insert(e.dnsChannel);
    return r;
}
}
bool sameDataplane(const Plan& a,const Plan& b) {
    if ((a.mode==Mode::On)!=(b.mode==Mode::On) || a.entries.size()!=b.entries.size()) return false;
    return std::equal(a.entries.begin(),a.entries.end(),b.entries.begin(),equivalent);
}
bool Delta::empty() const { return !modeChanged && affected.empty() && startDns.empty() && stopDns.empty(); }
Delta diff(const Plan& oldPlan,const Plan& newPlan) {
    Delta d; d.modeChanged=(oldPlan.mode==Mode::On)!=(newPlan.mode==Mode::On);
    std::map<Uid,const Entry*> old,newer;
    for (const auto& e:oldPlan.entries) old[e.uid]=&e;
    for (const auto& e:newPlan.entries) newer[e.uid]=&e;
    std::set<Uid> ids;
    for (const auto& [uid,e]:old) { (void)e; ids.insert(uid); }
    for (const auto& [uid,e]:newer) { (void)e; ids.insert(uid); }
    for (auto u:ids) {
        auto a=old.find(u), b=newer.find(u);
        if (a==old.end() || b==newer.end() || !equivalent(*a->second,*b->second)) d.affected.push_back(u);
    }
    auto ch1=channelsFor(oldPlan), ch2=channelsFor(newPlan);
    std::set_difference(ch2.begin(),ch2.end(),ch1.begin(),ch1.end(),std::back_inserter(d.startDns));
    std::set_difference(ch1.begin(),ch1.end(),ch2.begin(),ch2.end(),std::back_inserter(d.stopDns));
    return d;
}

bool Scheduler::submit(Mask dirty,Time now) {
    if (!dirty || (dirty & ~static_cast<Mask>(All))) return false;
    std::lock_guard<std::mutex> lock(mu_);
    if (stopped_ || generation_==std::numeric_limits<std::uint64_t>::max()) return false;
    using namespace std::chrono;
    ++generation_;
    if (!pending_) { first_=now; urgent_=false; }
    pending_|=dirty | activeDirty_;
    urgent_ |= (pending_ & (HardLoss|SourceLoss|Power|Integrity|Manual))!=0;
    due_=urgent_?now:std::min(now+milliseconds(150),first_+milliseconds(400));
    cv_.notify_all();
    return true;
}
std::optional<Work> Scheduler::takeLocked(Time now) {
    if (stopped_ || active_ || !pending_ || now<due_) return std::nullopt;
    Work w{generation_,pending_}; active_=w.token; activeDirty_=pending_; pending_=0; urgent_=false;
    return w;
}
std::optional<Work> Scheduler::takeReady(Time now) {
    std::lock_guard<std::mutex> lock(mu_); return takeLocked(now);
}
std::optional<Work> Scheduler::waitTake() {
    std::unique_lock<std::mutex> lock(mu_);
    for (;;) {
        if (stopped_) return std::nullopt;
        if (auto w=takeLocked(Clock::now())) return w;
        if (active_ || !pending_) cv_.wait(lock); else cv_.wait_until(lock,due_);
    }
}
void Scheduler::finish(std::uint64_t token) {
    std::lock_guard<std::mutex> lock(mu_);
    if (active_==token) { active_=0; activeDirty_=0; cv_.notify_all(); }
}
bool Scheduler::current(std::uint64_t token) const {
    std::lock_guard<std::mutex> lock(mu_);
    return token && !stopped_ && active_==token && generation_==token;
}
bool Scheduler::latest(std::uint64_t token) const {
    std::lock_guard<std::mutex> lock(mu_);
    return token && !stopped_ && generation_==token;
}
bool Scheduler::publishCurrent(std::uint64_t token,const std::function<void()>& publish) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!token || stopped_ || active_!=token || generation_!=token || !publish) return false;
    publish(); return true;
}
void Scheduler::stop() { std::lock_guard<std::mutex> lock(mu_); stopped_=true; cv_.notify_all(); }

bool FaultBudget::advance(std::uint64_t c,std::uint64_t r,std::uint64_t m) {
    if (initialized_ && (c<context_ || r<recovery_ || m<manual_)) return false;
    if (initialized_ && c==context_ && r==recovery_ && m==manual_) return false;
    initialized_=true; context_=c; recovery_=r; manual_=m;
    used_=0; latched_=false; deadline_.reset(); return true;
}
bool FaultBudget::attempt(Time now) {
    if (!initialized_ || latched_) return false;
    if (!deadline_) deadline_=now+std::chrono::seconds(3);
    if (now>=*deadline_ || used_>=2) { latched_=true; return false; }
    ++used_;
    return true;
}
} // namespace pdm
