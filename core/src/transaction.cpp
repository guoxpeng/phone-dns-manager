#include "pdm/transaction.hpp"
#include <exception>

namespace pdm {
namespace {
bool validPlan(const Plan& p) {
    if (p.mode!=Mode::On) return p.entries.empty() && p.issues.empty();
    Uid prev=0;
    bool first=true;
    for (const auto& e:p.entries) {
        if (!first && e.uid<=prev) return false;
        first=false; prev=e.uid;
        if (e.decision==Decision::Unknown) continue;
        if (e.uid<10000 || e.apps.empty() || e.instanceKeys.size()!=e.apps.size()) return false;
        for (const auto& i:e.instanceKeys) if (i.empty()) return false;
        if (e.decision==Decision::Protected && (!e.selected || !e.v4 || e.nativeDns ||
            e.pathId.empty() || e.networkKey.empty() || e.dnsChannel.empty())) return false;
        if (e.decision==Decision::Direct && (e.selected || !e.nativeDns || (!e.v4 && !e.v6) ||
            e.networkKey.empty() || !e.dnsChannel.empty() || !e.pathId.empty())) return false;
        if (e.decision==Decision::Block && (!e.selected || e.v4 || e.v6 || e.nativeDns ||
            !e.dnsChannel.empty() || !e.pathId.empty())) return false;
    }
    return true;
}
ApplyResult result(ApplyCode code,Phase phase,const char* detail,bool confirmed=false,bool blocked=false) {
    return {code,phase,confirmed,blocked,detail};
}
}
ApplyResult Transaction::apply(const Plan& desired,const Current& current,bool forceVerify) {
    // Unknown current callback must not permit writes.
    const auto live=[&]() { return current && current(); };
    if (!live()) return result(ApplyCode::Stale,Phase::None,"obsolete operation");
    if (!validPlan(desired)) {
        invalidate();
        return result(ApplyCode::Unsupported,Phase::None,"invalid plan structure");
    }
    Phase phase=Phase::None;
    bool started=false;
    auto fail=[&](const char* reason) {
        if (started) backend_.abortPreserving();
        reliable_=false;
        return result(live()?ApplyCode::Failed:ApplyCode::Stale,phase,reason);
    };
    try {
        if (desired.mode!=Mode::On) {
            // Even empty old plan on startup isn't proof that old hooks are gone.
            if (reliable_ && confirmed_.mode!=Mode::On && !forceVerify) {
                confirmed_=desired;
                return result(ApplyCode::NoChange,Phase::None,"already released",true);
            }
            phase=Phase::Release; started=true;
            if (!live() || !backend_.releaseOwned(current) || !live()) return fail("owned cleanup incomplete or superseded");
            confirmed_=desired; reliable_=true;
            return result(ApplyCode::Applied,phase,"owned cleanup verified",true);
        }
        if (hasUnknown(desired)) {
            phase=Phase::Unsupported; started=true;
            // A missing DNS/UID proof may not be presented as blocked. Preserve
            // old safe restrictions; optionally quarantine known groups.
            bool blocked=backend_.quarantine(confirmed_,desired,current);
            backend_.abortPreserving();
            reliable_=false;
            if (!live()) return result(ApplyCode::Stale,phase,"unsupported context superseded");
            // Even a partial quarantine cannot make an incomplete plan safe.
            (void)blocked;
            return result(ApplyCode::Unsupported,phase,"requested policy contains unverified identities or paths");
        }
        const Delta delta=diff(confirmed_,desired);
        if (reliable_ && delta.empty()) {
            if (!forceVerify) {
                if (!live()) return result(ApplyCode::Stale,Phase::None,"obsolete no-op");
                confirmed_=desired;
                return result(ApplyCode::NoChange,Phase::None,"no actual change",true);
            }
            phase=Phase::VerifyActive;
            if (backend_.verifyActive(desired,current) && live()) {
                confirmed_=desired;
                return result(ApplyCode::NoChange,phase,"integrity verified",true);
            }
            // An integrity failure makes historical state unreliable. Recover
            // against actual journal below, not a false no-op.
            reliable_=false;
            if (!live()) return result(ApplyCode::Stale,phase,"integrity check superseded");
        }
        const bool recover=!reliable_;
        started=true;
        const auto step=[&](Phase p,const std::function<bool()>& op) {
            phase=p; return live() && op() && live();
        };
        if (!step(Phase::Begin,[&]{return backend_.begin(confirmed_,desired,delta,recover,current);})) return fail("preflight/ownership failed");
        if (!step(Phase::Restrict,[&]{return backend_.restrict(confirmed_,desired,delta,current);})) return fail("persistent guard not established");
        if (!step(Phase::Prepare,[&]{return backend_.prepare(desired,delta,current);})) return fail("candidate preparation failed");
        if (!step(Phase::VerifyStaged,[&]{return backend_.verifyStaged(desired,delta,current);})) return fail("candidate proof failed");
        if (!step(Phase::Activate,[&]{return backend_.activate(desired,delta,current);})) return fail("activation failed");
        if (!step(Phase::VerifyActive,[&]{return backend_.verifyActive(desired,current);})) return fail("active readback failed");
        if (!step(Phase::Finalize,[&]{return backend_.finalize(desired,delta,current);})) return fail("owned cleanup/journal failed");
        if (!live()) return fail("publication superseded");
        confirmed_=desired; reliable_=true;
        return result(ApplyCode::Applied,phase,"verified transaction",true);
    } catch (const std::exception&) {
        return fail("backend exception");
    } catch (...) { return fail("unknown backend exception"); }
}
} // namespace pdm
