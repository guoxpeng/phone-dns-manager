// pdm_daemon.cpp — V3.2 控制面进程（POSIX/Android）
//
// 整改要点（对应审核 P0-01 / P0-04）：
//   · 唯一协调器线程 + 唯一配置事实源（DaemonCore/control.hpp）；
//   · Unix socket 位于专属根目录（0700），socket 0600；
//   · SO_PEERCRED 校验（仅 root 或与 daemon 同 uid）；
//   · 单实例 flock 锁；已有路径非本实例对象/非 socket 一律拒绝且不删除；
//   · 事件驱动 poll 无限等待，无定时轮询；SIGTERM/SIGINT 经 self-pipe 唤醒，
//     优雅退出并只清理自己创建的 socket（dev/ino 核对）；
//   · accept/poll 持续失败有界退出，不热循环；慢连接有 2 秒读/写 deadline。
// 说明：不实现真实数据面、不触碰系统路由/防火墙、不调用外部 VPN up/down。
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include "control.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace {

volatile sig_atomic_t g_stop = 0;
int g_wake[2] = {-1, -1};

void onSignal(int) {
    g_stop = 1;
    const char b = 1;
    const ssize_t r = ::write(g_wake[1], &b, 1);
    (void)r;
}

bool writeAll(int fd, const char* p, std::size_t n) {
    while (n > 0) {
        const ssize_t w = ::write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        p += w;
        n -= static_cast<std::size_t>(w);
    }
    return true;
}

void sendReply(int c, const std::string& resp) {
    std::string out = resp;
    out.push_back('\n');
    (void)writeAll(c, out.data(), out.size());
}

void serveClient(int c, pdm::control::DaemonCore& core) {
#if defined(SO_PEERCRED)
    struct ucred cred{};
    socklen_t clen = sizeof(cred);
    if (::getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        clen != static_cast<socklen_t>(sizeof(cred))) {
        sendReply(c, "{\"ok\":false,\"code\":\"peercred_unavailable\",\"error\":\"无法验证对端身份\"}");
        return;
    }
    const uid_t me = ::geteuid();
    if (!(cred.uid == 0 || cred.uid == me)) {
        sendReply(c, "{\"ok\":false,\"code\":\"permission_denied\",\"error\":\"仅允许 root 控制连接\"}");
        return;
    }
#endif

    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(2);
    std::string buf;
    buf.reserve(512);

    for (;;) {
        const auto now = Clock::now();
        if (now >= deadline) break;
        long long remainMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (remainMs <= 0) remainMs = 1;
        if (remainMs > 1000) remainMs = 1000;

        struct pollfd pfd{};
        pfd.fd = c;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, static_cast<int>(remainMs));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (pr == 0) continue; // 未到 deadline 的分段等待
        if (pfd.revents & (POLLIN | POLLHUP)) {
            char tmp[512];
            const ssize_t n = ::read(c, tmp, sizeof(tmp));
            if (n < 0) {
                if (errno == EINTR) continue;
                return;
            }
            if (n == 0) break; // 对端半关闭/EOF
            buf.append(tmp, static_cast<std::size_t>(n));
            if (buf.find('\n') != std::string::npos) break;
            if (buf.size() > pdm::control::kMaxLine) {
                sendReply(c, "{\"ok\":false,\"code\":\"frame_too_large\",\"error\":\"请求超过 4096 字节上限\"}");
                return;
            }
        } else if (pfd.revents & (POLLERR | POLLNVAL)) {
            return;
        }
    }
    if (buf.empty()) return;

    const std::size_t nl = buf.find('\n');
    std::string line = (nl == std::string::npos) ? buf : buf.substr(0, nl);
    std::string resp = core.handleLine(line);
    if (resp.empty()) resp = "{\"ok\":false,\"code\":\"internal_error\"}";
    sendReply(c, resp);
}

} // namespace

int main(int argc, char** argv) {
    std::string root = "/data/adb/pdm-v32-skel";
    if (const char* env = ::getenv("PDM_ROOT")) {
        if (env[0] != '\0') root = env;
    }
    std::string sockPath = root + "/run/pdm.sock";
    std::string cfgPath = root + "/config.json";
    if (argc > 1) sockPath = argv[1];
    if (argc > 2) cfgPath = argv[2];

    if (sockPath.empty() || sockPath[0] != '/') {
        std::fprintf(stderr, "pdm_daemon: socket path must be absolute\n");
        return 2;
    }
    sockaddr_un addr{};
    if (sockPath.size() + 1 > sizeof(addr.sun_path)) {
        std::fprintf(stderr, "pdm_daemon: socket path too long\n");
        return 2;
    }
    const std::size_t slash = sockPath.find_last_of('/');
    const std::string dir = (slash == std::string::npos) ? std::string() : sockPath.substr(0, slash);
    struct stat dst{};
    if (dir.empty() || ::stat(dir.c_str(), &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        std::fprintf(stderr, "pdm_daemon: socket directory missing: %s\n", dir.c_str());
        return 2;
    }
    if (::geteuid() == 0) {
        // 生产约束：root 运行时 socket 目录必须归 root 且禁止组/其他访问（0700 由 service.sh 创建）
        if (dst.st_uid != 0 || (dst.st_mode & 0077) != 0) {
            std::fprintf(stderr, "pdm_daemon: socket directory must be root-owned 0700\n");
            return 2;
        }
    }

    const std::string lockPath = sockPath + ".lock";
    const int lockFd = ::open(lockPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lockFd < 0) {
        std::fprintf(stderr, "pdm_daemon: cannot open lock: %s\n", std::strerror(errno));
        return 1;
    }
    if (::flock(lockFd, LOCK_EX | LOCK_NB) != 0) {
        std::fprintf(stderr, "pdm_daemon: another instance is running\n");
        ::close(lockFd);
        return 1;
    }
    (void)::ftruncate(lockFd, 0);
    {
        char pidbuf[32];
        const int n = std::snprintf(pidbuf, sizeof(pidbuf), "%d\n", static_cast<int>(::getpid()));
        if (n > 0) (void)writeAll(lockFd, pidbuf, static_cast<std::size_t>(n));
    }

    // 已有 socket 路径判定：非 socket / 非本 uid 一律拒绝且不删除；仅清理已死 socket
    struct stat sst{};
    if (::lstat(sockPath.c_str(), &sst) == 0) {
        if (!S_ISSOCK(sst.st_mode)) {
            std::fprintf(stderr, "pdm_daemon: refuse: path exists and is not a socket\n");
            ::close(lockFd);
            return 1;
        }
        if (sst.st_uid != ::geteuid()) {
            std::fprintf(stderr, "pdm_daemon: refuse: socket owned by another uid\n");
            ::close(lockFd);
            return 1;
        }
        int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        bool alive = false;
        if (probe >= 0) {
            sockaddr_un pa{};
            pa.sun_family = AF_UNIX;
            std::strncpy(pa.sun_path, sockPath.c_str(), sizeof(pa.sun_path) - 1);
            if (::connect(probe, reinterpret_cast<sockaddr*>(&pa), sizeof(pa)) == 0) alive = true;
            ::close(probe);
        }
        if (alive) {
            std::fprintf(stderr, "pdm_daemon: refuse: live socket already exists\n");
            ::close(lockFd);
            return 1;
        }
        if (::unlink(sockPath.c_str()) != 0) {
            std::fprintf(stderr, "pdm_daemon: cannot remove stale socket: %s\n", std::strerror(errno));
            ::close(lockFd);
            return 1;
        }
    }

    const int srv = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv < 0) {
        std::fprintf(stderr, "pdm_daemon: socket failed: %s\n", std::strerror(errno));
        ::close(lockFd);
        return 1;
    }
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sockPath.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr, "pdm_daemon: bind failed: %s\n", std::strerror(errno));
        ::close(srv);
        ::close(lockFd);
        return 1;
    }
    if (::chmod(sockPath.c_str(), 0600) != 0) {
        std::fprintf(stderr, "pdm_daemon: chmod failed: %s\n", std::strerror(errno));
        (void)::unlink(sockPath.c_str());
        ::close(srv);
        ::close(lockFd);
        return 1;
    }
    if (::listen(srv, 16) != 0) {
        std::fprintf(stderr, "pdm_daemon: listen failed: %s\n", std::strerror(errno));
        (void)::unlink(sockPath.c_str());
        ::close(srv);
        ::close(lockFd);
        return 1;
    }
    struct stat own{};
    if (::lstat(sockPath.c_str(), &own) != 0) {
        std::fprintf(stderr, "pdm_daemon: cannot stat own socket\n");
        (void)::unlink(sockPath.c_str());
        ::close(srv);
        ::close(lockFd);
        return 1;
    }

    if (::pipe(g_wake) != 0) {
        std::fprintf(stderr, "pdm_daemon: pipe failed: %s\n", std::strerror(errno));
        (void)::unlink(sockPath.c_str());
        ::close(srv);
        ::close(lockFd);
        return 1;
    }
    for (int i = 0; i < 2; ++i) {
        (void)::fcntl(g_wake[i], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(g_wake[i], F_SETFL, O_NONBLOCK);
    }
    struct sigaction sa{};
    sa.sa_handler = onSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);
    ::signal(SIGPIPE, SIG_IGN);

    pdm::control::DaemonCore core;
    std::string err;
    if (!core.init(cfgPath, err)) {
        std::fprintf(stderr, "pdm_daemon: config init failed (fail-closed): %s\n", err.c_str());
        ::close(g_wake[0]);
        ::close(g_wake[1]);
        (void)::unlink(sockPath.c_str());
        ::close(srv);
        ::close(lockFd);
        return 1;
    }

    int acceptFailStreak = 0;
    int pollFailStreak = 0;
    for (;;) {
        if (g_stop != 0) break;
        struct pollfd fds[2]{};
        fds[0].fd = srv;
        fds[0].events = POLLIN;
        fds[1].fd = g_wake[0];
        fds[1].events = POLLIN;
        const int pr = ::poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            if (++pollFailStreak > 8) break;
            continue;
        }
        pollFailStreak = 0;
        if (fds[1].revents & POLLIN) {
            char drain[32];
            while (::read(g_wake[0], drain, sizeof(drain)) > 0) {
            }
        }
        if (g_stop != 0) break;
        if (fds[0].revents & POLLIN) {
            const int c = ::accept4(srv, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (++acceptFailStreak > 16) break; // 持续错误：退出而不是热循环
                const struct timespec ts{0, 100 * 1000 * 1000};
                (void)::nanosleep(&ts, nullptr);
                continue;
            }
            acceptFailStreak = 0;
            const struct timeval tv{2, 0};
            (void)::setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            serveClient(c, core);
            ::close(c);
            if (core.stopping()) break;
        }
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
    }

    core.shutdown();
    ::close(srv);
    struct stat cur{};
    if (::lstat(sockPath.c_str(), &cur) == 0 && S_ISSOCK(cur.st_mode) &&
        cur.st_dev == own.st_dev && cur.st_ino == own.st_ino) {
        (void)::unlink(sockPath.c_str());
    }
    ::close(g_wake[0]);
    ::close(g_wake[1]);
    ::close(lockFd);
    return 0;
}
