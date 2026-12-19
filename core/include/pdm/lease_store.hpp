#pragma once
#include "pdm/vpn_link.hpp"

namespace pdm {
// Durable metadata primitive for the single writer. The directory must already
// exist, be owned by euid, mode 0700, and not be a symlink. A failed fsync/
// read/CAS is an UNKNOWN outcome: do not issue a VPN command. Does not create
// directories, modify config, or control any network resource.
class LeaseStore {
public:
    explicit LeaseStore(std::string directory):directory_(std::move(directory)) {}
    std::optional<VpnLease> load() const;
    bool compareExchange(const VpnLease& expected,const VpnLease& next) const;
private:
    std::string directory_;
};
}
