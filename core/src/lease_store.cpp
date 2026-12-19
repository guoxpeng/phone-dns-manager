#include "pdm/lease_store.hpp"
#include <array>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string_view>

namespace pdm {
namespace {
constexpr char name[]="vpn-link.lease";
constexpr char lockName[]="vpn-link.lock";
constexpr std::size_t maxFile=8192;
struct Fd {
    int fd=-1;
    explicit Fd(int n):fd(n){}
    ~Fd(){if(fd>=0)::close(fd);}
    Fd(const Fd&)=delete; Fd& operator=(const Fd&)=delete;
    operator int() const {return fd;}
};
bool valid(const VpnLease& l) {
    if (l.phase==LeasePhase::None) return l.coreId.empty() && l.profileKey.empty() &&
        l.prefsKey.empty() && l.operationId.empty() && l.userIntentEpoch==0;
    if (l.phase!=LeasePhase::StopPending && l.phase!=LeasePhase::OwnedStopped && l.phase!=LeasePhase::RestorePending) return false;
    if (!l.userIntentEpoch) return false;
    for(const auto* s:{&l.coreId,&l.profileKey,&l.prefsKey,&l.operationId})
        if(s->empty() || s->size()>512) return false;
    return true;
}
bool equal(const VpnLease& a,const VpnLease& b) {
    return a.phase==b.phase && a.coreId==b.coreId && a.profileKey==b.profileKey &&
           a.prefsKey==b.prefsKey && a.operationId==b.operationId && a.userIntentEpoch==b.userIntentEpoch;
}
bool privateDir(int fd) {
    struct stat st{};
    return fd>=0 && ::fstat(fd,&st)==0 && S_ISDIR(st.st_mode) &&
           st.st_uid==::geteuid() && (st.st_mode&0777)==0700;
}
bool privateFile(int fd) {
    struct stat st{};
    return fd>=0 && ::fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_nlink==1 &&
           st.st_uid==::geteuid() && (st.st_mode&0777)==0600;
}
std::string hex(const std::string& s) {
    static constexpr char alphabet[]="0123456789abcdef";
    std::string out;
    for(unsigned char c:s){out+=alphabet[c>>4];out+=alphabet[c&15];}
    return out;
}
int digit(char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;return -1;}
std::optional<std::string> unhex(std::string_view s) {
    if(s.size()%2 || s.size()>1024) return std::nullopt;
    std::string result;
    for(std::size_t i=0;i<s.size();i+=2){int a=digit(s[i]),b=digit(s[i+1]);if(a<0||b<0)return std::nullopt;result+=static_cast<char>(a*16+b);}
    return result;
}
std::string encode(const VpnLease& l) {
    return "PDM-VPN-LEASE-1\n"+std::to_string(static_cast<unsigned>(l.phase))+"\n"+
        std::to_string(l.userIntentEpoch)+"\n"+hex(l.coreId)+"\n"+hex(l.profileKey)+"\n"+
        hex(l.prefsKey)+"\n"+hex(l.operationId)+"\n";
}
template<class T> bool number(std::string_view s,T& out) {
    if(s.empty())return false;
    auto r=std::from_chars(s.data(),s.data()+s.size(),out);
    return r.ec==std::errc{} && r.ptr==s.data()+s.size();
}
std::optional<VpnLease> decode(std::string_view s) {
    std::array<std::string_view,7> lines;
    for(auto& line:lines){auto i=s.find('\n');if(i==s.npos)return std::nullopt;line=s.substr(0,i);s.remove_prefix(i+1);}
    if(!s.empty()||lines[0]!="PDM-VPN-LEASE-1")return std::nullopt;
    unsigned phase=0;std::uint64_t epoch=0;
    if(!number(lines[1],phase)||phase>static_cast<unsigned>(LeasePhase::RestorePending)||!number(lines[2],epoch))return std::nullopt;
    auto c=unhex(lines[3]),p=unhex(lines[4]),f=unhex(lines[5]),o=unhex(lines[6]);
    if(!c||!p||!f||!o)return std::nullopt;
    VpnLease l{static_cast<LeasePhase>(phase),*c,*p,*f,*o,epoch};
    if(!valid(l))return std::nullopt;
    return l;
}
std::optional<VpnLease> readLease(int dir) {
    Fd file(::openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    if(file.fd<0) return errno==ENOENT?std::optional<VpnLease>(VpnLease{}):std::nullopt;
    if(!privateFile(file))return std::nullopt;
    std::array<char,maxFile+1> buf{};
    std::size_t used=0;
    // Bounded regular file reads; no recurring retry on error.
    while(used<buf.size()) {
        const auto n=::read(file,buf.data()+used,buf.size()-used);
        if(n<0)return std::nullopt;
        if(n==0)break;
        used+=static_cast<std::size_t>(n);
    }
    if(used>maxFile)return std::nullopt;
    return decode(std::string_view(buf.data(),used));
}
bool writeAll(int file,const std::string& s) {
    std::size_t off=0;
    while(off<s.size()){
        const auto n=::write(file,s.data()+off,s.size()-off);
        if(n<=0)return false;
        off+=static_cast<std::size_t>(n);
    }
    return ::fsync(file)==0;
}
}
std::optional<VpnLease> LeaseStore::load() const {
    Fd dir(::open(directory_.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    if(!privateDir(dir))return std::nullopt;
    Fd lock(::openat(dir,lockName,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600));
    if(!privateFile(lock)||::flock(lock,LOCK_SH|LOCK_NB)!=0)return std::nullopt;
    return readLease(dir);
}
bool LeaseStore::compareExchange(const VpnLease& expected,const VpnLease& next) const {
    if(!valid(expected)||!valid(next))return false;
    Fd dir(::open(directory_.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));
    if(!privateDir(dir))return false;
    Fd lock(::openat(dir,lockName,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600));
    if(!privateFile(lock)||::flock(lock,LOCK_EX|LOCK_NB)!=0)return false;
    const auto old=readLease(dir);
    if(!old||!equal(*old,expected))return false;
    // O_EXCL protects against existing/orphan/foreign temp files. No blind deletion.
    const std::string temp=".vpn-link.tmp."+std::to_string(::getpid())+"."+std::to_string(Clock::now().time_since_epoch().count());
    Fd file(::openat(dir,temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));
    if(file.fd<0)return false;
    const bool written=privateFile(file)&&writeAll(file,encode(next));
    if(!written||::renameat(dir,temp.c_str(),dir,name)!=0){
        // Only exact temp created by this transaction, private directory.
        ::unlinkat(dir,temp.c_str(),0);return false;
    }
    // Failure after rename is ambiguous; caller must not issue control.
    return ::fsync(dir)==0;
}
}
