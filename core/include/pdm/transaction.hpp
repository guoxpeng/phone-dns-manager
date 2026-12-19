#pragma once
#include "pdm/core.hpp"
#include <functional>
#include <string>

namespace pdm {
// A token must be checked by the adapter immediately before EVERY kernel
// mutation and after blocking I/O; on cancellation it may only preserve or
// tighten existing verified-owned restrictions. Never release on stale token.
using Current = std::function<bool()>;

enum class ApplyCode { Applied, NoChange, Unsupported, Stale, Failed };
enum class Phase { None, Begin, Restrict, Prepare, VerifyStaged, Activate, VerifyActive, Finalize, Release, Unsupported };
struct ApplyResult {
    ApplyCode code = ApplyCode::Failed;
    Phase phase = Phase::None;
    bool confirmed = false;   // true only for complete read-back verified plan
    bool blockedVerified = false; // all protected blocked only if adapter can prove it
    std::string detail;
};
// Platform-specific boundary. Nothing here supplies shell commands or assumes
// an Android DNS API exists. Implementations MUST enforce the contract in docs.
class Backend {
public:
    virtual ~Backend() = default;
    // Recover journal, check ownership/capabilities and actual generation.
    // When recover=true, adapter must compare actual owned objects from journal,
    // not rely on last confirmed plan or blindly delete anything.
    virtual bool begin(const Plan& previous,const Plan& desired,const Delta&,bool recover,const Current&) = 0;
    // Restrict affected previously/newly protected identities under verified
    // terminal + output guard, including resolver-origin flows. On identity reuse
    // or missing proof, refuse instead of blocking unrelated UID.
    virtual bool restrict(const Plan&,const Plan&,const Delta&,const Current&) = 0;
    virtual bool prepare(const Plan&,const Delta&,const Current&) = 0;
    virtual bool verifyStaged(const Plan&,const Delta&,const Current&) = 0;
    // Admit only verified paths while retaining continuous guard. Never open
    // unchecked fallback; release of deselected identities only by proven consent.
    virtual bool activate(const Plan&,const Delta&,const Current&) = 0;
    virtual bool verifyActive(const Plan&,const Current&) = 0;
    // Retire only unreferenced owned objects; verify journal and cleanup outcome.
    virtual bool finalize(const Plan&,const Delta&,const Current&) = 0;
    // Explicit OFF/BYPASS consent only, verify exact cleanup even after daemon crash.
    virtual bool releaseOwned(const Current&) = 0;
    // On unsupported or failed transaction preserve/tighten verified-owned
    // restrictions; NEVER restore an unsafe old path or delete guard. It is
    // permitted to do nothing if ownership/identity uncertain. noexcept.
    virtual void abortPreserving() noexcept = 0;
    // May tighten provably-identified affected protection groups. Returns true
    // only if ALL requested protected identities and their DNS are proven blocked.
    // Otherwise false. Called synchronously, bounded; no global writes.
    virtual bool quarantine(const Plan&,const Plan&,const Current&) = 0;
};
class Transaction {
public:
    explicit Transaction(Backend& backend): backend_(backend) {}
    // Exactly one coordinator thread may call apply(); cancel via Current.
    // forceVerify is for actual Integrity/SourceLoss/restore events, not UI reads.
    ApplyResult apply(const Plan& desired,const Current& current,bool forceVerify=false);
    const Plan& lastConfirmed() const { return confirmed_; }
    bool reliable() const { return reliable_; }
    // On observation/adapter loss mark cached proof invalid without loosening.
    void invalidate() noexcept { backend_.abortPreserving(); reliable_=false; }
private:
    Backend& backend_;
    Plan confirmed_{};
    bool reliable_ = false; // startup must reconcile owned journal
};
} // namespace pdm
