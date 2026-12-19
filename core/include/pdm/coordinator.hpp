#pragma once
#include "pdm/transaction.hpp"
#include "pdm/vpn_link.hpp"

namespace pdm {
struct LinkAck { std::string operationId; Proof attributed=Proof::Unknown; };
struct Snapshot {
    Config config;
    Facts facts;
    std::optional<LinkFacts> linkFacts;
    std::optional<LinkAck> linkAck;
    // Unique across restart, provided by adapter. Empty => never issue.
    std::string linkOperationId;
};
class Observer {
public:
    virtual ~Observer()=default;
    // Update only dirty objects, use verified semantic epochs, bounded I/O.
    // OFF must be discoverable even if VPN/network probes fail.
    virtual std::optional<Snapshot> observe(Mask dirty,const Current& current)=0;
};
struct Status {
    std::uint64_t token=0;
    bool latest=false; // read-side snapshot; newer event invalidates it
    std::optional<Plan> requested;
    ApplyResult outcome;
    std::optional<LinkResult> vpnLink;
};
class Coordinator {
public:
    Coordinator(Observer& observer,Backend& backend,VpnLinkBackend* linkBackend=nullptr)
        :observer_(observer),transaction_(backend) {
        if (linkBackend) link_.emplace(*linkBackend);
    }
    // Sources send confirmed relevant hints; drop exact owned ACK and unrelated
    // notifications, never ignore unexplained external deletion.
    bool notify(Mask dirty) {return scheduler_.submit(dirty);}
    void run(); // one thread; block until event/one-shot deadline; initial sync
    void stop() {scheduler_.stop();} // process termination only; OFF is a Power event
    std::optional<Status> status() const; // no probes, no network I/O
private:
    Observer& observer_;
    Transaction transaction_;
    std::optional<VpnLinkController> link_;
    Scheduler scheduler_;
    mutable std::mutex statusMutex_;
    std::optional<Status> status_;
};
}
