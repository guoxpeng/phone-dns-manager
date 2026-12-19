#pragma once
#include "pdm/core.hpp"
#include <cstddef>

namespace pdm {
// Linux RTNETLINK event signal only; never writes routes. Every signal is a
// hint; device adapter must reread affected facts and compare semantic epochs.
struct RouteHint {
    std::uint16_t type=0;
    std::uint8_t family=0, prefixLength=0, protocol=0;
    std::uint32_t ifindex=0, table=0, sequence=0;
};
struct NetlinkSignal { Mask dirty=0; bool lost=false; std::vector<RouteHint> hints; };
NetlinkSignal parseRouteMessages(const void* buffer,std::size_t length);
class RouteListener {
public:
    RouteListener() = default;
    ~RouteListener();
    RouteListener(const RouteListener&)=delete;
    RouteListener& operator=(const RouteListener&)=delete;
    bool open(); // subscribe all required groups, failures surfaced
    void close();
    // Caller integrates fd() into the coordinator's blocking event wait.
    // Drain just one datagram per call; EAGAIN gives empty signal.
    int fd() const { return fd_; }
    NetlinkSignal receive();
private:
    int fd_=-1;
};
}
