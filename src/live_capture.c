/*
 * live_capture.c - Native Linux AF_PACKET SOCK_RAW passive capture with BPF & privilege drop
 * Copyright 2026 Purpose Built Automation LLC
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include "pba_tls_tap.h"

#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_live_stop_requested = 0;

/*
 * Classic BPF filter for Ethernet/Loopback interfaces (W2):
 * Accepts IPv4 TCP, IPv6 TCP/ext-headers, and 802.1Q/802.1ad/QinQ VLAN frames.
 */
static const struct sock_filter ETH_TCP_BPF[] = {
    BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),                      /* [0]  EtherType */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800U, 0, 2),          /* [1]  IPv4? -> [2] : [4] */
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),                      /* [2]  IPv4 proto */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6U, 10, 11),             /* [3]  TCP? -> [14] : [15] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86DDU, 0, 6),          /* [4]  IPv6? -> [5] : [11] */
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 20),                      /* [5]  IPv6 Next Header */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6U, 7, 0),               /* [6]  TCP -> [14] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 6, 0),               /* [7]  Hop-by-Hop -> [14] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 43U, 5, 0),              /* [8]  Routing -> [14] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 44U, 4, 0),              /* [9]  Fragment -> [14] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 60U, 3, 4),              /* [10] DestOpts -> [14] : [15] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100U, 2, 0),          /* [11] 802.1Q -> [14] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x88A8U, 1, 0),          /* [12] 802.1ad -> [14] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x9100U, 0, 1),          /* [13] QinQ -> [14] : [15] */
    BPF_STMT(BPF_RET | BPF_K, 65536U),                           /* [14] ACCEPT (PBA_MAX_PACKET_BYTES) */
    BPF_STMT(BPF_RET | BPF_K, 0U)                                /* [15] REJECT */
};

/*
 * Classic BPF filter for L3 Raw-IP interfaces (ARPHRD_NONE, e.g. TUN/WireGuard).
 */
static const struct sock_filter RAW_TCP_BPF[] = {
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),                       /* [0]  IP version nibble */
    BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xF0U),                  /* [1]  version << 4 */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40U, 0, 2),            /* [2]  IPv4? -> [3] : [5] */
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),                       /* [3]  IPv4 proto */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6U, 7, 8),               /* [4]  TCP? -> [12] : [13] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x60U, 0, 7),            /* [5]  IPv6? -> [6] : [13] */
    BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),                       /* [6]  IPv6 Next Header */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6U, 4, 0),               /* [7]  TCP -> [12] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 3, 0),               /* [8]  Hop-by-Hop -> [12] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 43U, 2, 0),              /* [9]  Routing -> [12] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 44U, 1, 0),              /* [10] Fragment -> [12] */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 60U, 0, 1),              /* [11] DestOpts -> [12] : [13] */
    BPF_STMT(BPF_RET | BPF_K, 65536U),                           /* [12] ACCEPT (PBA_MAX_PACKET_BYTES) */
    BPF_STMT(BPF_RET | BPF_K, 0U)                                /* [13] REJECT */
};

static void handle_stop_signal(int signo) {
    (void)signo;
    g_live_stop_requested = 1;
}

static bool validate_ifname(const char *ifname) {
    if (ifname == nullptr || ifname[0] == '\0') {
        return false;
    }
    size_t len = strlen(ifname);
    if (len >= IFNAMSIZ) {
        return false;
    }
    for (size_t i = 0U; i < len; i += 1U) {
        unsigned char c = (unsigned char)ifname[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '-' || c == '_' || c == '.' || c == ':';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static enum pba_status attach_tcp_bpf_filter(int fd, const char *ifname) {
    struct ifreq ifr = {0};
    size_t n = strlen(ifname);
    if (n >= sizeof(ifr.ifr_name)) {
        return PBA_ERR_INVALID_ARG;
    }
    memcpy(ifr.ifr_name, ifname, n);
    ifr.ifr_name[n] = '\0';

    bool is_raw_ip = false;
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0 && ifr.ifr_hwaddr.sa_family == ARPHRD_NONE) {
        is_raw_ip = true;
    }

    struct sock_filter prog_copy[16] = {0};
    unsigned short prog_len = 0U;
    if (is_raw_ip) {
        prog_len = (unsigned short)(sizeof(RAW_TCP_BPF) / sizeof(RAW_TCP_BPF[0]));
        memcpy(prog_copy, RAW_TCP_BPF, sizeof(RAW_TCP_BPF));
    } else {
        prog_len = (unsigned short)(sizeof(ETH_TCP_BPF) / sizeof(ETH_TCP_BPF[0]));
        memcpy(prog_copy, ETH_TCP_BPF, sizeof(ETH_TCP_BPF));
    }

    struct sock_fprog fprog = {
        .len = prog_len,
        .filter = prog_copy
    };
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, (socklen_t)sizeof(fprog)) != 0) {
        return PBA_ERR_IO;
    }
    return PBA_OK;
}

static enum pba_status drop_capture_privileges(void) {
    /* W1: Prevent ptrace/core dumps and block privilege escalation */
    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
        return PBA_ERR_PERM;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        return PBA_ERR_PERM;
    }

    if (geteuid() == 0U || getuid() == 0U || getegid() == 0U || getgid() == 0U) {
        uid_t target_uid = 65534U;
        gid_t target_gid = 65534U;
        struct passwd *pw = getpwnam("nobody");
        if (pw != nullptr && pw->pw_uid != 0U && pw->pw_gid != 0U) {
            target_uid = pw->pw_uid;
            target_gid = pw->pw_gid;
        }
        if (setgroups(0U, nullptr) != 0) {
            return PBA_ERR_PERM;
        }
        if (setresgid(target_gid, target_gid, target_gid) != 0 ||
            setresuid(target_uid, target_uid, target_uid) != 0) {
            return PBA_ERR_PERM;
        }

        uid_t ruid = 0U, euid = 0U, suid = 0U;
        gid_t rgid = 0U, egid = 0U, sgid = 0U;
        if (getresuid(&ruid, &euid, &suid) != 0 ||
            getresgid(&rgid, &egid, &sgid) != 0 ||
            ruid == 0U || euid == 0U || suid == 0U ||
            rgid == 0U || egid == 0U || sgid == 0U) {
            return PBA_ERR_PERM;
        }
        /* R2: Re-apply PR_SET_DUMPABLE after setresuid() against non-default suid_dumpable sysctls */
        if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
            return PBA_ERR_PERM;
        }
    }

    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0
    };
    struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3] = {0};

    /* Drop all effective, permitted, and inheritable Linux capabilities */
    if (syscall(SYS_capset, &hdr, caps) != 0) {
        /* W1: Reset hdr fields before capget in case kernel modified hdr.version */
        hdr.version = _LINUX_CAPABILITY_VERSION_3;
        hdr.pid = 0;
        struct __user_cap_data_struct cur[_LINUX_CAPABILITY_U32S_3] = {0};
        if (syscall(SYS_capget, &hdr, cur) != 0) {
            return PBA_ERR_PERM;
        }
        for (size_t i = 0U; i < _LINUX_CAPABILITY_U32S_3; i += 1U) {
            if (cur[i].effective != 0U || cur[i].permitted != 0U || cur[i].inheritable != 0U) {
                return PBA_ERR_PERM;
            }
        }
    }

    return PBA_OK;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

static uint64_t realtime_ns(void) {
    struct timespec ts = {0};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0U;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

enum pba_status pba_capture_live_iface(
    pba_session_table_t *table,
    const char *ifname,
    uint64_t max_packets,
    uint32_t duration_sec
) {
    if (table == nullptr || !validate_ifname(ifname)) {
        return PBA_ERR_INVALID_ARG;
    }

    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0U) {
        return PBA_ERR_IO;
    }

    /*
     * B2: Open with protocol 0 so zero packets from unrelated interfaces are queued
     * prior to attaching the BPF filter and binding to the requested interface.
     */
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (errno == EPERM || errno == EACCES) {
            return PBA_ERR_PERM;
        }
        return PBA_ERR_IO;
    }

    /* W2: Attach classic BPF TCP/VLAN filter BEFORE bind() */
    enum pba_status bpf_st = attach_tcp_bpf_filter(fd, ifname);
    if (bpf_st != PBA_OK) {
        close(fd);
        return bpf_st;
    }

    struct sockaddr_ll sll = {0};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifidx;

    if (bind(fd, (const struct sockaddr *)&sll, (socklen_t)sizeof(sll)) != 0) {
        int saved = errno;
        close(fd);
        return (saved == EPERM || saved == EACCES) ? PBA_ERR_PERM : PBA_ERR_IO;
    }

    /* Drop root UID/GID, dumpable bit, and CAP_NET_RAW immediately after bind() */
    enum pba_status drop_st = drop_capture_privileges();
    if (drop_st != PBA_OK) {
        close(fd);
        return drop_st;
    }

    g_live_stop_requested = 0;
    struct sigaction sa = {0};
    sa.sa_handler = handle_stop_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    struct sigaction old_int = {0};
    struct sigaction old_term = {0};
    (void)sigaction(SIGINT, &sa, &old_int);
    (void)sigaction(SIGTERM, &sa, &old_term);

    uint64_t pkt_limit = (max_packets > 0U) ? max_packets : 10000ULL;
    uint32_t dur_s = (duration_sec > 0U) ? duration_sec : 30U;
    if (dur_s > 86400U) {
        dur_s = 86400U;
    }

    uint64_t start_ms = monotonic_ms();
    uint64_t deadline_ms = start_ms + ((uint64_t)dur_s * 1000ULL);
    uint64_t seen = 0U;
    enum pba_status loop_status = PBA_OK;

    while (!g_live_stop_requested && seen < pkt_limit) {
        uint64_t now_ms = monotonic_ms();
        if (now_ms >= deadline_ms) {
            break;
        }
        uint64_t rem_ms = deadline_ms - now_ms;
        int wait_ms = (rem_ms > 200ULL) ? 200 : (int)rem_ms;

        struct pollfd pfd = {
            .fd = fd,
            .events = POLLIN,
            .revents = 0
        };
        int pr = poll(&pfd, 1U, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            loop_status = PBA_ERR_IO;
            break;
        }
        if (pr == 0) {
            continue;
        }
        /* B2: Exit cleanly on interface/socket errors instead of spinning at 100% CPU */
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            loop_status = PBA_ERR_IO;
            break;
        }
        if ((pfd.revents & POLLIN) == 0) {
            continue;
        }

        for (size_t batch = 0U; batch < 64U && !g_live_stop_requested && seen < pkt_limit; batch += 1U) {
            struct sockaddr_ll from = {0};
            socklen_t from_len = (socklen_t)sizeof(from);
            ssize_t n = recvfrom(
                fd,
                table->scratch_frame,
                sizeof(table->scratch_frame),
                MSG_DONTWAIT,
                (struct sockaddr *)&from,
                &from_len
            );
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    break;
                }
                loop_status = PBA_ERR_IO;
                g_live_stop_requested = 1;
                break;
            }
            if (n == 0) {
                break;
            }

            /* W2: Suppress duplicate outgoing frames on loopback interfaces */
            if (from.sll_hatype == ARPHRD_LOOPBACK && from.sll_pkttype == PACKET_OUTGOING) {
                continue;
            }

            uint32_t linktype = PBA_LINKTYPE_ETHERNET;
            if (from.sll_hatype == ARPHRD_NONE) {
                linktype = PBA_LINKTYPE_RAW;
            }
            (void)pba_parse_packet(
                table, table->scratch_frame, (size_t)n, linktype, realtime_ns()
            );
            seen += 1U;
        }
    }

    (void)sigaction(SIGINT, &old_int, nullptr);
    (void)sigaction(SIGTERM, &old_term, nullptr);
    close(fd);
    return loop_status;
}
