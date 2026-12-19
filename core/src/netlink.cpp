#include "pdm/netlink.hpp"
#include <cerrno>
#include <cstring>
#include <linux/netlink.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <limits>

namespace pdm {
namespace {
NetlinkSignal lost() { return {SourceLoss|Integrity,true,{}}; }
template<class T> bool payload(const unsigned char* bytes,const nlmsghdr& h,T& result) {
    if (h.nlmsg_len<NLMSG_LENGTH(sizeof(T))) return false;
    std::memcpy(&result,bytes+NLMSG_HDRLEN,sizeof(T));
    return true;
}
// Only read numeric route/rule fields used for relevance filtering; validate
// every attribute's framing. Missing ifindex/table remains unknown, not proof.
bool attributes(const unsigned char* ptr,std::size_t len,bool rule,RouteHint& hint) {
    while (len) {
        rtattr attr{};
        if (len<sizeof(attr)) return false;
        std::memcpy(&attr,ptr,sizeof(attr));
        if (attr.rta_len<sizeof(attr) || attr.rta_len>len) return false;
        const bool outInterface=!rule && attr.rta_type==RTA_OIF;
        const bool table=rule?attr.rta_type==FRA_TABLE:attr.rta_type==RTA_TABLE;
        if (outInterface || table) {
            if (attr.rta_len!=RTA_LENGTH(sizeof(std::uint32_t))) return false;
            std::uint32_t value=0;
            std::memcpy(&value,ptr+RTA_LENGTH(0),sizeof(value));
            if (outInterface) hint.ifindex=value; else hint.table=value;
        }
        const std::size_t aligned=RTA_ALIGN(static_cast<std::size_t>(attr.rta_len));
        if(aligned>len) return attr.rta_len==len;
        ptr+=aligned;len-=aligned;
    }
    return true;
}
bool getHint(const unsigned char* bytes,const nlmsghdr& h,RouteHint& hint) {
    hint.type=h.nlmsg_type;hint.sequence=h.nlmsg_seq;
    switch(h.nlmsg_type) {
        case RTM_NEWLINK:case RTM_DELLINK: {
            ifinfomsg v{};if(!payload(bytes,h,v))return false;
            hint.family=v.ifi_family;hint.ifindex=static_cast<std::uint32_t>(v.ifi_index);return true;
        }
        case RTM_NEWADDR:case RTM_DELADDR: {
            ifaddrmsg v{};if(!payload(bytes,h,v))return false;
            hint.family=v.ifa_family;hint.prefixLength=v.ifa_prefixlen;hint.ifindex=v.ifa_index;return true;
        }
        case RTM_NEWNEIGH:case RTM_DELNEIGH: {
            ndmsg v{};if(!payload(bytes,h,v))return false;
            hint.family=v.ndm_family;hint.ifindex=static_cast<std::uint32_t>(v.ndm_ifindex);return true;
        }
        case RTM_NEWROUTE:case RTM_DELROUTE: {
            rtmsg v{};if(!payload(bytes,h,v))return false;
            hint.family=v.rtm_family;hint.prefixLength=v.rtm_dst_len;hint.protocol=v.rtm_protocol;hint.table=v.rtm_table;
            const auto offset=NLMSG_ALIGN(NLMSG_LENGTH(sizeof(v)));
            return offset<=h.nlmsg_len && attributes(bytes+offset,h.nlmsg_len-offset,false,hint);
        }
        case RTM_NEWRULE:case RTM_DELRULE: {
            fib_rule_hdr v{};if(!payload(bytes,h,v))return false;
            hint.family=v.family;hint.prefixLength=v.dst_len;hint.table=v.table;
            const auto offset=NLMSG_ALIGN(NLMSG_LENGTH(sizeof(v)));
            return offset<=h.nlmsg_len && attributes(bytes+offset,h.nlmsg_len-offset,true,hint);
        }
        default:return false;
    }
}
}
NetlinkSignal parseRouteMessages(const void* buffer,std::size_t length) {
    if (!buffer || !length || length>static_cast<std::size_t>(std::numeric_limits<int>::max())) return lost();
    const auto* bytes=static_cast<const unsigned char*>(buffer);
    NetlinkSignal out;
    // memcpy instead of unaligned casts, and validate every frame boundary.
    while (length) {
        nlmsghdr h{};
        if (length<sizeof(h)) return lost();
        std::memcpy(&h,bytes,sizeof(h));
        if (h.nlmsg_len<sizeof(h) || h.nlmsg_len>length) return lost();
        if (h.nlmsg_flags & NLM_F_DUMP_INTR) return lost();
        const bool event=h.nlmsg_type==RTM_NEWLINK || h.nlmsg_type==RTM_DELLINK ||
            h.nlmsg_type==RTM_NEWADDR || h.nlmsg_type==RTM_DELADDR ||
            h.nlmsg_type==RTM_NEWROUTE || h.nlmsg_type==RTM_DELROUTE ||
            h.nlmsg_type==RTM_NEWNEIGH || h.nlmsg_type==RTM_DELNEIGH ||
            h.nlmsg_type==RTM_NEWRULE || h.nlmsg_type==RTM_DELRULE;
        if (event) {
            RouteHint hint;
            if(out.hints.size()>=256 || !getHint(bytes,h,hint))return lost();
            out.hints.push_back(hint);
        }
        switch (h.nlmsg_type) {
            case NLMSG_OVERRUN: return lost();
            case NLMSG_ERROR: {
                nlmsgerr e{};
                if (h.nlmsg_len<NLMSG_LENGTH(sizeof(e))) return lost();
                std::memcpy(&e,bytes+NLMSG_HDRLEN,sizeof(e));
                if (e.error) return lost();
                break;
            }
            case RTM_NEWLINK: case RTM_NEWADDR: case RTM_NEWROUTE: case RTM_NEWNEIGH:
                out.dirty|=Network; break;
            case RTM_DELLINK: case RTM_DELADDR: case RTM_DELROUTE:
                // Removal is only a hint until actual loss of authorized path
                // is resolved; conservatively prioritise invalidation/inspection.
                out.dirty|=Network|Integrity; break;
            case RTM_DELNEIGH: out.dirty|=Network; break;
            case RTM_NEWRULE: case RTM_DELRULE: out.dirty|=Integrity; break;
            default: break;
        }
        const std::size_t aligned=NLMSG_ALIGN(static_cast<std::size_t>(h.nlmsg_len));
        if (aligned>length) {
            if (h.nlmsg_len==length) break;
            return lost();
        }
        bytes+=aligned; length-=aligned;
    }
    return out;
}
RouteListener::~RouteListener() { close(); }
bool RouteListener::open() {
    close();
    fd_=::socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
    if (fd_<0) return false;
    // Subscribe RTM groups explicitly, including IPv6 policy rules.
    sockaddr_nl addr{}; addr.nl_family=AF_NETLINK;
    if (::bind(fd_,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0) {close();return false;}
    const int groups[]={RTNLGRP_LINK,RTNLGRP_NEIGH,RTNLGRP_IPV4_IFADDR,RTNLGRP_IPV6_IFADDR,
                        RTNLGRP_IPV4_ROUTE,RTNLGRP_IPV6_ROUTE,RTNLGRP_IPV4_RULE,RTNLGRP_IPV6_RULE};
    for (int group:groups)
        if (::setsockopt(fd_,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&group,sizeof(group))!=0) {close();return false;}
    // Do NOT suppress ENOBUFS. Missing notifications require explicit resync.
    int size=256*1024;
    (void)::setsockopt(fd_,SOL_SOCKET,SO_RCVBUF,&size,sizeof(size));
    return true;
}
void RouteListener::close() { if(fd_>=0) {::close(fd_);fd_=-1;} }
NetlinkSignal RouteListener::receive() {
    if (fd_<0) return lost();
    std::array<unsigned char,32768> buf{};
    sockaddr_nl from{};
    iovec iov{buf.data(),buf.size()};
    msghdr msg{};
    msg.msg_name=&from;msg.msg_namelen=sizeof(from);msg.msg_iov=&iov;msg.msg_iovlen=1;
    const auto n=::recvmsg(fd_,&msg,MSG_DONTWAIT);
    if (n<0) {
        if(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR) return {};
        return lost();
    }
    if (n==0 || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) || msg.msg_namelen<sizeof(sockaddr_nl) ||
        from.nl_family!=AF_NETLINK || from.nl_pid!=0) return lost();
    return parseRouteMessages(buf.data(),static_cast<std::size_t>(n));
}
}
