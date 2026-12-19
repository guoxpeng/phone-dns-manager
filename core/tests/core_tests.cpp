#include "pdm/core.hpp"
#include "pdm/transaction.hpp"
#include "pdm/vpn_link.hpp"
#include "pdm/netlink.hpp"
#include "pdm/coordinator.hpp"
#include "pdm/lease_store.hpp"
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <sys/stat.h>
#include <sys/socket.h>
#include <linux/rtnetlink.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace pdm;
using namespace std::chrono_literals;
namespace {
unsigned checks=0;
#define CHECK(x) do { ++checks; if (!(x)) throw std::runtime_error(std::string(__FILE__)+":"+std::to_string(__LINE__)+" " #x); } while(false)
constexpr Proof V=Proof::Verified, U=Proof::Unknown, N=Proof::Denied;
AppId a{"test.protected",0}, b{"com.tencent.mm",0}, c{"com.tencent.mobileqq",0};
Facts facts() {
    Facts f; f.epoch={1,2,3}; f.identitySnapshotComplete=true; f.eventSourcesHealthy=true;
    auto& cp=f.cap; cp.stamp=f.epoch;
    cp.identityLifecycle=cp.ownedObjects=cp.routeTerminal4=cp.routeTerminal6=cp.outputGuard4=cp.outputGuard6=V;
    cp.dnsOrigin=cp.dnsBlock=cp.pinnedContinuity=cp.directIsolation=cp.platformPolicyCompatible=V;
    f.apps={{a,10101,IdentityKind::Ordinary,V,"install-a"},{b,10102,IdentityKind::Ordinary,V,"install-b"},
            {c,10103,IdentityKind::Ordinary,V,"install-c"},{{"vpn.carrier",0},10010,IdentityKind::Excluded,V,"vpn-carrier"}};
    for (auto uid:{10101u,10102u,10103u}) f.direct.push_back({uid,f.epoch,V,V,V,false,"physical"});
    PathFact p; p.id="vpn";p.kind=PathKind::PhoneVpn;p.networkKey="tunnel/gen-1";p.exitId="home-node";p.stamp=f.epoch;
    p.authorized=p.routeV4=p.routeV6=p.boundGuardV4=p.boundGuardV6=p.upstreamNoFallback=V;
    p.dns={V,V,V,V,V,V,"vpn-dns",false};
    f.paths.push_back(p);
    p.id="gateway";p.kind=PathKind::TrustedGateway;p.networkKey="wifi/A/gw-2";p.exitId="";
    p.gatewayIdentity=V;p.gatewayV6Authorized=N;p.routeV6=N;p.boundGuardV6=N;p.dns.channelKey="gateway-dns";
    f.paths.push_back(p);
    return f;
}
Config config() {Config c;c.enabled=true;c.rev=7;c.selected={{a,""}};return c;}
const Entry& entry(const Plan& p,Uid uid) {
    for(const auto& e:p.entries) if(e.uid==uid) return e;
    throw std::runtime_error("missing UID");
}
void policy() {
    auto f=facts();auto c1=config();
    auto p=decide(c1,f);
    CHECK(!hasUnknown(p));CHECK(p.entries.size()==3);
    CHECK(entry(p,10101).decision==Decision::Protected);CHECK(entry(p,10101).pathId=="gateway");
    CHECK(entry(p,10101).v4 && !entry(p,10101).v6);
    CHECK(entry(p,10102).decision==Decision::Direct && entry(p,10102).nativeDns && entry(p,10102).v6);
    CHECK(entry(p,10103).decision==Decision::Direct);
    auto base=p;
    f.paths[1].gatewayIdentity=U;
    p=decide(c1,f);CHECK(entry(p,10101).pathId=="vpn");CHECK(entry(p,10101).v6);
    CHECK(diff(base,p).affected==std::vector<Uid>{10101}); CHECK(diff(base,p).startDns==std::vector<std::string>{"vpn-dns"});
    c1.ipv6Auto=false; CHECK(!entry(decide(c1,f),10101).v6);
    c1.ipv6Auto=true;f.paths[0].boundGuardV6=U; CHECK(!entry(decide(c1,f),10101).v6);
    f.paths[0].dns.v4Transport=U; p=decide(c1,f);CHECK(entry(p,10101).decision==Decision::Block);
    CHECK(!entry(p,10101).v4 && !entry(p,10101).v6);
    f=facts();c1.selected={{a,"home-node"}};p=decide(c1,f);CHECK(entry(p,10101).pathId=="vpn");
    f.paths[0].exitId="other";p=decide(c1,f);CHECK(entry(p,10101).decision==Decision::Block);
    CHECK(entry(p,10101).reason==Reason::PinnedExitUnavailable);
    f=facts();f.cap.pinnedContinuity=U;CHECK(entry(decide(c1,f),10101).decision==Decision::Block);
    f=facts();c1=config(); f.cap.dnsOrigin=U;CHECK(entry(decide(c1,f),10101).decision==Decision::Unknown);
    f=facts();f.cap.outputGuard6=U;CHECK(entry(decide(c1,f),10101).decision==Decision::Unknown);
    f=facts();f.cap.platformPolicyCompatible=N;CHECK(hasUnknown(decide(c1,f)));
    f=facts();f.paths[1].stamp.network++;CHECK(entry(decide(c1,f),10101).pathId=="vpn");
    f=facts();f.paths[1].dns.channelKey=f.paths[0].dns.channelKey;CHECK(entry(decide(c1,f),10101).decision==Decision::Block);
    f=facts();f.paths.push_back(f.paths[1]);CHECK(entry(decide(c1,f),10101).pathId=="vpn");
    f=facts();f.apps[1].uid=10101; p=decide(c1,f);CHECK(hasUnknown(p));CHECK(entry(p,10101).reason==Reason::SharedUidConflict);
    c1.selected.push_back({b,""});p=decide(c1,f);CHECK(entry(p,10101).decision==Decision::Protected);
    f=facts();c1=config();f.apps[0].instanceKey="";CHECK(hasUnknown(decide(c1,f)));
    f=facts();f.apps[0].instanceKey="reinstalled";CHECK(!sameDataplane(base,decide(c1,f)));
    f=facts();f.apps.erase(f.apps.begin());CHECK(hasUnknown(decide(c1,f)));
    f=facts();c1.selected.clear();p=decide(c1,f);CHECK(entry(p,10101).decision==Decision::Direct);
    CHECK(diff(base,p).stopDns==std::vector<std::string>{"gateway-dns"});
    c1.enabled=false;c1.abroad=true;CHECK(decide(c1,f).mode==Mode::Off);
    c1.enabled=true;CHECK(decide(c1,f).mode==Mode::Bypass);CHECK(decide(c1,f).entries.empty());
    c1=config();f=facts();f.eventSourcesHealthy=false;p=decide(c1,f);CHECK(entry(p,10101).decision==Decision::Block);
    CHECK(hasUnknown(p));
    f=facts();auto rev=base;rev.rev++;CHECK(sameDataplane(base,rev));CHECK(diff(base,rev).empty());
    // DNS cache channel sharing: add a second protected app, no additional resolver.
    c1.selected.push_back({b,""});p=decide(c1,f);CHECK(diff(base,p).startDns.empty());
}
void events() {
    Scheduler s; const Time t{};
    CHECK(!s.takeReady(t));CHECK(!s.submit(0,t));CHECK(!s.submit(0x80000000,t));
    CHECK(s.submit(Network,t));CHECK(!s.takeReady(t+149ms));
    for (int n=1;n<=4;++n) CHECK(s.submit(Network,t+100ms*n));
    auto w=s.takeReady(t+400ms);CHECK(w && w->dirty==Network);CHECK(s.current(w->token));
    CHECK(s.submit(Configuration,t+401ms));CHECK(!s.current(w->token));CHECK(!s.takeReady(t+1s));
    s.finish(w->token);auto w2=s.takeReady(t+600ms);CHECK(w2 && (w2->dirty&Network) && (w2->dirty&Configuration));
    CHECK(s.submit(HardLoss,t+601ms));s.finish(w2->token);auto w3=s.takeReady(t+601ms);CHECK(w3 && (w3->dirty&HardLoss));
    s.finish(w3->token);CHECK(!s.takeReady(t+100h));s.stop();CHECK(!s.submit(Network,t+101h));
    FaultBudget budget;CHECK(!budget.attempt(t));CHECK(budget.advance(1,0,0));CHECK(budget.attempt(t));
    CHECK(!budget.advance(1,0,0));CHECK(budget.attempt(t+1s));CHECK(!budget.attempt(t+2s));CHECK(budget.latched());
    for(int i=0;i<1000;++i) CHECK(!budget.advance(1,0,0) && !budget.attempt(t+3s));
    CHECK(budget.advance(1,1,0));CHECK(budget.attempt(t+4s));CHECK(!budget.attempt(t+8s));
    CHECK(budget.advance(2,1,1));CHECK(!budget.advance(1,2,1));CHECK(budget.attempt(t+9s));
    Scheduler actual;std::atomic<bool> ready{false};
    std::thread waiter([&]{auto job=actual.waitTake();ready=job && (job->dirty&Power);if(job)actual.finish(job->token);});
    CHECK(actual.submit(Power));waiter.join();CHECK(ready);actual.stop();
}

struct Mock : Backend {
    std::vector<std::string> calls;
    std::string failAt,cancelAt;
    bool alive=true,recoverSeen=false,guard=false,opened=false;
    bool run(const std::string& name,const Current& current) {
        calls.push_back(name);
        if(name==cancelAt) alive=false;
        return current() && name!=failAt;
    }
    bool begin(const Plan&,const Plan&,const Delta&,bool recover,const Current& current) override {recoverSeen=recover;return run("begin",current);}
    bool restrict(const Plan&,const Plan&,const Delta&,const Current& current) override {bool ok=run("restrict",current);if(ok)guard=true;return ok;}
    bool prepare(const Plan&,const Delta&,const Current& current) override {CHECK(guard);return run("prepare",current);}
    bool verifyStaged(const Plan&,const Delta&,const Current& current) override {CHECK(guard);return run("verify-staged",current);}
    bool activate(const Plan&,const Delta&,const Current& current) override {CHECK(guard);bool ok=run("activate",current);if(ok)opened=true;return ok;}
    bool verifyActive(const Plan&,const Current& current) override {return run("verify-active",current);}
    bool finalize(const Plan&,const Delta&,const Current& current) override {CHECK(guard);return run("finalize",current);}
    bool releaseOwned(const Current& current) override {bool ok=run("release",current);if(ok)guard=opened=false;return ok;}
    void abortPreserving() noexcept override {calls.push_back("abort");opened=false;}
    bool quarantine(const Plan&,const Plan&,const Current& current) override {return run("quarantine",current);}
};
void transaction() {
    auto p=decide(config(),facts());Mock m;Transaction tx(m);auto live=[&]{return m.alive;};
    CHECK(tx.apply(p,live).code==ApplyCode::Applied);CHECK(m.recoverSeen && m.guard && tx.reliable());
    CHECK(m.calls==std::vector<std::string>({"begin","restrict","prepare","verify-staged","activate","verify-active","finalize"}));
    m.calls.clear();CHECK(tx.apply(p,live).code==ApplyCode::NoChange);CHECK(m.calls.empty());
    CHECK(tx.apply(p,live,true).code==ApplyCode::NoChange);CHECK(m.calls==std::vector<std::string>{"verify-active"});
    for(const auto* phase:{"begin","restrict","prepare","verify-staged","activate","verify-active","finalize"}) {
        Mock fail;Transaction neverCommit(fail);fail.failAt=phase;auto ok=[&]{return fail.alive;};
        CHECK(neverCommit.apply(p,ok).code==ApplyCode::Failed);CHECK(!neverCommit.reliable());CHECK(fail.calls.back()=="abort");
        CHECK(!fail.opened);
    }
    Mock cancelled;cancelled.cancelAt="prepare";Transaction cancelTx(cancelled);
    CHECK(cancelTx.apply(p,[&]{return cancelled.alive;}).code==ApplyCode::Stale);
    CHECK(std::find(cancelled.calls.begin(),cancelled.calls.end(),"activate")==cancelled.calls.end());CHECK(cancelled.guard);
    auto f=facts();f.cap.dnsOrigin=U;auto unsupported=decide(config(),f);
    m.calls.clear();CHECK(tx.apply(unsupported,live).code==ApplyCode::Unsupported);CHECK(!tx.reliable());
    CHECK(m.calls==std::vector<std::string>({"quarantine","abort"}));
    m.calls.clear();CHECK(tx.apply(p,live).code==ApplyCode::Applied);CHECK(m.recoverSeen);
    Config off;auto o=decide(off,f);m.calls.clear();CHECK(tx.apply(o,live).confirmed);CHECK(m.calls==std::vector<std::string>{"release"});
    CHECK(!m.guard);Mock startup;Transaction clean(startup);CHECK(clean.apply(o,[&]{return true;}).confirmed);CHECK(startup.calls==std::vector<std::string>{"release"});
    CHECK(clean.apply(p,[] { return false; }).code==ApplyCode::Stale);
    auto malformed=p;malformed.entries[0].v4=false;
    CHECK(clean.apply(malformed,[] { return true; }).code==ApplyCode::Unsupported);
    auto emptyFacts=Facts{};auto emptyCfg=config();emptyCfg.selected.clear();
    CHECK(hasUnknown(decide(emptyCfg,emptyFacts)));
}
void vpnLink() {
    auto cfg=config();auto f=facts();auto p=decide(cfg,f);VpnLease lease;
    LinkFacts l;l.stamp=f.epoch;l.run=VpnRun::Running;l.profileKnown=l.trustedProfileActive=true;
    l.profileKey="trusted-A";l.gatewayPathId="gateway";l.coreId="vpn-service";l.prefsKey="prefs-immutable";l.userIntentEpoch=1;
    l.controlOwned=l.gatewaySafeAfterStop=l.protectedGuardIndependent=l.directUnaffected=l.userWantsRunning=l.vpnStateFresh=V;
    CHECK(decideVpnLink(cfg,p,true,l,lease).action==LinkAction::None);
    cfg.autoWifiCut=true;
    CHECK(decideVpnLink(cfg,p,true,l,lease).action==LinkAction::Stop);
    CHECK(decideVpnLink(cfg,p,false,l,lease).action==LinkAction::None);
    auto pending=pendingVpnLease(cfg,p,true,l,lease,"stop-1");CHECK(pending && pending->phase==LeasePhase::StopPending);
    CHECK(decideVpnLink(cfg,p,true,l,*pending).action==LinkAction::AwaitAck);
    l.run=VpnRun::Stopped;CHECK(!acknowledgeVpnLease(*pending,l,"other",V));CHECK(!acknowledgeVpnLease(*pending,l,"stop-1",U));
    auto owned=acknowledgeVpnLease(*pending,l,"stop-1",V);CHECK(owned && owned->phase==LeasePhase::OwnedStopped);
    CHECK(decideVpnLink(cfg,p,true,l,*owned).action==LinkAction::None);
    l.profileKnown=false;CHECK(decideVpnLink(cfg,p,false,l,*owned).action==LinkAction::None); // transient unknown
    l.profileKnown=true;l.trustedProfileActive=false;
    CHECK(decideVpnLink(cfg,p,false,l,*owned).action==LinkAction::Restore);
    auto restore=pendingVpnLease(cfg,p,false,l,*owned,"restore-1");CHECK(restore && restore->phase==LeasePhase::RestorePending);
    l.run=VpnRun::Running;CHECK(acknowledgeVpnLease(*restore,l,"restore-1",V)->phase==LeasePhase::None);
    CHECK(decideVpnLink(cfg,p,false,l,*owned).action==LinkAction::DropLease);
    l.run=VpnRun::Stopped;l.userIntentEpoch=2;CHECK(decideVpnLink(cfg,p,false,l,*owned).action==LinkAction::DropLease);
    l.userIntentEpoch=1;l.controlOwned=U;CHECK(decideVpnLink(cfg,p,false,l,*owned).action==LinkAction::Unsupported);
    l.controlOwned=V;cfg.autoWifiCut=false;CHECK(decideVpnLink(cfg,p,false,l,*owned).action==LinkAction::Restore);
    l.run=VpnRun::Running;l.trustedProfileActive=true;cfg.autoWifiCut=true;cfg.selected={{a,"home-node"}};p=decide(cfg,f);
    CHECK(decideVpnLink(cfg,p,true,l,lease).action==LinkAction::None);CHECK(!pendingVpnLease(cfg,p,true,l,lease,"bad"));
}

struct MockLink : VpnLinkBackend {
    VpnLease lease;
    bool durable=true, suppress=false, called=false;
    std::function<void()> beforeIssue;
    LinkDelivery delivery=LinkDelivery::Accepted;
    std::optional<VpnLease> loadLease() override {return lease;}
    bool storeLease(const VpnLease& expected,const VpnLease& next) override {
        if (!durable || expected.phase!=lease.phase || expected.operationId!=lease.operationId) return false;
        lease=next;return true;
    }
    bool suppressAndDrop(const VpnLease&,const Current& c) override {
        if (!c()) return false;
        suppress=true;lease={};return true;
    }
    LinkDelivery issue(LinkAction,const VpnLease& pending,const Current& c) override {
        CHECK(c()); CHECK(lease.phase==pending.phase && lease.operationId==pending.operationId);
        if(beforeIssue) beforeIssue();
        called=true;return delivery;
    }
};
void linkController() {
    auto cfg=config();cfg.autoWifiCut=true;auto f=facts();auto p=decide(cfg,f);
    LinkFacts l;l.stamp=f.epoch;l.run=VpnRun::Running;l.profileKnown=l.trustedProfileActive=true;
    l.profileKey="trusted-A";l.gatewayPathId="gateway";l.coreId="vpn-service";l.prefsKey="prefs";l.userIntentEpoch=1;
    l.controlOwned=l.gatewaySafeAfterStop=l.protectedGuardIndependent=l.directUnaffected=l.userWantsRunning=l.vpnStateFresh=V;
    MockLink b;VpnLinkController ctrl(b);auto current=[] {return true;};
    b.durable=false;
    CHECK(ctrl.run(cfg,p,true,l,"one",current).delivery==LinkDelivery::NotSent);CHECK(!b.called);
    b.durable=true;b.delivery=LinkDelivery::NotSent;
    CHECK(ctrl.run(cfg,p,true,l,"two",current).delivery==LinkDelivery::NotSent);CHECK(b.called && b.lease.phase==LeasePhase::StopPending);
    b.called=false;CHECK(ctrl.run(cfg,p,true,l,"three",current).decision==LinkAction::AwaitAck);CHECK(!b.called);
    // A new unrelated fresh backend simulates a genuinely accepted operation.
    b.lease={};b.delivery=LinkDelivery::Accepted;
    CHECK(ctrl.run(cfg,p,true,l,"accepted",current).delivery==LinkDelivery::Accepted);
    CHECK(!ctrl.ack(l,"accepted",V,current));l.run=VpnRun::Stopped;CHECK(ctrl.ack(l,"accepted",V,current));
    CHECK(b.lease.phase==LeasePhase::OwnedStopped);
    l.trustedProfileActive=false;b.delivery=LinkDelivery::Accepted;
    CHECK(ctrl.run(cfg,p,false,l,"four",current).decision==LinkAction::Restore);
    CHECK(b.lease.phase==LeasePhase::RestorePending);
    l.run=VpnRun::Running;CHECK(ctrl.ack(l,"four",V,current));CHECK(b.lease.phase==LeasePhase::None);
}
struct MockObserver : Observer {
    unsigned called=0;
    bool withLink=false;
    std::optional<Snapshot> observe(Mask,const Current& current) override {
        ++called;if(!current())return std::nullopt;Snapshot snap;snap.config=config();snap.facts=facts();
        if(withLink){
            snap.config.autoWifiCut=true;
            LinkFacts l;l.stamp=snap.facts.epoch;l.run=VpnRun::Running;l.profileKnown=l.trustedProfileActive=true;
            l.profileKey="trusted-A";l.gatewayPathId="gateway";l.coreId="vpn-service";l.prefsKey="prefs";l.userIntentEpoch=1;
            l.controlOwned=l.gatewaySafeAfterStop=l.protectedGuardIndependent=l.directUnaffected=l.userWantsRunning=l.vpnStateFresh=V;
            snap.linkFacts=l;snap.linkOperationId="coordinator-test";
        }
        return snap;
    }
};
void coordinator() {
    MockObserver obs;Mock m;Coordinator co(obs,m);
    std::thread thread([&]{co.run();});
    // test-only deadline; production coordinator no periodic wakeup/read.
    auto deadline=Clock::now()+5s;
    while(!co.status() && Clock::now()<deadline) std::this_thread::sleep_for(1ms);
    auto st=co.status();co.stop();thread.join();
    CHECK(st && st->outcome.confirmed && st->latest);CHECK(obs.called==1);
    MockObserver linked;linked.withLink=true;Mock plane;MockLink control;
    control.beforeIssue=[&]{CHECK(plane.guard && plane.opened);CHECK(plane.calls.back()=="finalize");};
    Coordinator withLink(linked,plane,&control);std::thread linkThread([&]{withLink.run();});
    deadline=Clock::now()+5s;
    while(!withLink.status() && Clock::now()<deadline) std::this_thread::sleep_for(1ms);
    auto linkedStatus=withLink.status();withLink.stop();linkThread.join();
    CHECK(linkedStatus && linkedStatus->outcome.confirmed && linkedStatus->vpnLink);
    CHECK(linkedStatus->vpnLink->decision==LinkAction::Stop && control.lease.phase==LeasePhase::StopPending);
}
void journal() {
    char t[]="/tmp/pdm-lease-test-XXXXXX";
    char* d=::mkdtemp(t);CHECK(d!=nullptr);
    const std::string dir=d;
    struct Remove {std::string p;~Remove(){std::error_code e;std::filesystem::remove_all(p,e);}} cleanup{dir};
    LeaseStore store(dir);VpnLease empty;
    auto initial=store.load();CHECK(initial && initial->phase==LeasePhase::None);
    VpnLease pending{LeasePhase::StopPending,"core","profile","prefs","operation",3};
    CHECK(store.compareExchange(empty,pending));CHECK(!store.compareExchange(empty,pending));
    auto l=store.load();CHECK(l && l->phase==LeasePhase::StopPending && l->operationId=="operation");
    auto owned=pending;owned.phase=LeasePhase::OwnedStopped;
    CHECK(store.compareExchange(pending,owned));CHECK(store.compareExchange(owned,empty));
    CHECK(store.load()->phase==LeasePhase::None);
    {std::ofstream bad(dir+"/vpn-link.lease");bad<<"bad";} CHECK(!store.load());CHECK(!store.compareExchange(empty,pending));
    std::filesystem::remove(dir+"/vpn-link.lease");std::filesystem::create_symlink("/dev/null",dir+"/vpn-link.lease");
    CHECK(!store.load());CHECK(!store.compareExchange(empty,pending));
    ::chmod(dir.c_str(),0777);CHECK(!store.load());::chmod(dir.c_str(),0700);
}
void netlink() {
    struct Packet {nlmsghdr h;rtmsg r;} pkt{};
    pkt.h.nlmsg_len=NLMSG_LENGTH(sizeof(rtmsg));pkt.h.nlmsg_type=RTM_NEWROUTE;
    pkt.r.rtm_family=AF_INET6;pkt.r.rtm_table=52;pkt.r.rtm_protocol=42;
    auto n=parseRouteMessages(&pkt,sizeof(pkt));CHECK(n.dirty==Network && !n.lost);
    CHECK(n.hints.size()==1 && n.hints[0].family==AF_INET6 && n.hints[0].table==52 && n.hints[0].protocol==42);
    pkt.h.nlmsg_type=RTM_DELROUTE;n=parseRouteMessages(&pkt,sizeof(pkt));CHECK((n.dirty&Integrity) && !n.lost);
    pkt.h.nlmsg_type=NLMSG_OVERRUN;CHECK(parseRouteMessages(&pkt,sizeof(pkt)).lost);
    pkt.h.nlmsg_type=RTM_NEWROUTE;pkt.h.nlmsg_len=0;CHECK(parseRouteMessages(&pkt,sizeof(pkt)).lost);
    pkt.h.nlmsg_len=sizeof(nlmsghdr);CHECK(parseRouteMessages(&pkt,sizeof(nlmsghdr)).lost);
    CHECK(parseRouteMessages(&pkt,1).lost);CHECK(parseRouteMessages(nullptr,0).lost);
    RouteListener l; // no live socket opened by unit tests
    CHECK(l.fd()==-1);CHECK(l.receive().lost);
}
}
int main() {
    try {policy();events();transaction();vpnLink();linkController();coordinator();journal();netlink();std::cout<<"PASS: "<<checks<<" checks (host, simulated backend; no device writes)\n";return 0;}
    catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
