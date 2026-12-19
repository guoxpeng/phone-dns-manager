#include "pdm/coordinator.hpp"

namespace pdm {
void Coordinator::run() {
    scheduler_.submit(All);
    while (auto work=scheduler_.waitTake()) {
        const auto token=work->token;
        const Current current=[&]{return scheduler_.current(token);};
        Status next; next.token=token;
        try {
            auto snap=observer_.observe(work->dirty,current);
            if (current()) {
                if (!snap) {
                    transaction_.invalidate();
                    next.outcome={ApplyCode::Unsupported,Phase::None,false,false,"observation incomplete"};
                } else {
                    next.requested=decide(snap->config,snap->facts);
                    const bool verify=(work->dirty&(Integrity|SourceLoss|Identity))!=0;
                    // Correlated ACK before decision; no command without an
                    // actual link adapter and fresh verified facts.
                    if (link_ && snap->linkFacts && snap->linkAck)
                        link_->ack(*snap->linkFacts,snap->linkAck->operationId,snap->linkAck->attributed,current);
                    const auto linkRun=[&](bool verified) {
                        if (!link_) return;
                        if (!snap->linkFacts) {
                            next.vpnLink=LinkResult{LinkAction::Unsupported,LinkDelivery::NotSent,"VPN facts unavailable"};
                            return;
                        }
                        next.vpnLink=link_->run(snap->config,*next.requested,verified,*snap->linkFacts,
                                               snap->linkOperationId,current);
                    };
                    // Explicit OFF/BYPASS permits releasing PDM, but first
                    // consider restoration of an owned VPN interruption.
                    if (next.requested->mode!=Mode::On) linkRun(false);
                    next.outcome=transaction_.apply(*next.requested,current,verify);
                    // Stop is only possible after actual applied and verified.
                    // Restore does not require a usable replacement path.
                    if (next.requested->mode==Mode::On) linkRun(next.outcome.confirmed);

                }
            } else {
                next.outcome={ApplyCode::Stale,Phase::None,false,false,"superseded observation"};
            }
        } catch (...) {
            transaction_.invalidate();
            next.outcome={ApplyCode::Failed,Phase::None,false,false,"observation/decision exception"};
        }
        // Never publish an obsolete plan. The callback writes only in-memory
        // status; CLI/UI may read it without starting another probe.
        scheduler_.publishCurrent(token,[&] {
            std::lock_guard<std::mutex> lock(statusMutex_);
            status_=std::move(next);
        });
        scheduler_.finish(token);
    }
}
std::optional<Status> Coordinator::status() const {
    std::optional<Status> copy;
    { std::lock_guard<std::mutex> lock(statusMutex_); copy=status_; }
    if (copy) copy->latest=scheduler_.latest(copy->token);
    return copy;
}
}
