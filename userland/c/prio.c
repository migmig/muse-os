/* prio.c — priority scheduling demo, MuseOS 0.18.0.
 *
 * Unmodified musl 1.2.5 (static PIE). Exercises the Linux
 * scheduling syscalls the kernel grew in 0.18.0:
 *   - getpriority/setpriority/nice (nice-weighted vruntime)
 *   - sched_setscheduler/getscheduler/setparam/getparam
 *     (SCHED_OTHER/FIFO/RR, priority ranges, rr interval)
 *   - sched_setaffinity/getaffinity (enforced CPU masks)
 *   - fork inheritance of nice
 *   - measured CPU share: three busy children pinned to CPU0
 *     at nice -5/0/+5 for 2.5 s; iteration counts should split
 *     roughly by CFS weight 3121:1024:335 (~9:3:1)
 *   - strict RT priority: a SCHED_RR child starves a
 *     nice -20 SCHED_OTHER child on the same CPU
 *
 * Counts are iteration counters, not wall-clock speed claims
 * (QEMU TCG); only ratios between children are checked.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sched.h>
#include <time.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/syscall.h>

/* musl stubs sched_setscheduler/getscheduler/setparam/getparam
 * as ENOSYS (its pthread uses sched_setattr), so call the
 * kernel's Linux syscalls directly. */
static int x_setscheduler(pid_t pid, int pol, const struct sched_param *p)
{ return syscall(SYS_sched_setscheduler, pid, pol, p); }
static int x_getscheduler(pid_t pid)
{ return syscall(SYS_sched_getscheduler, pid); }
static int x_setparam(pid_t pid, const struct sched_param *p)
{ return syscall(SYS_sched_setparam, pid, p); }
static int x_getparam(pid_t pid, struct sched_param *p)
{ return syscall(SYS_sched_getparam, pid, p); }

struct sched_attr {
    unsigned int size;
    unsigned int policy;
    unsigned long long flags;
    int nice;
    unsigned int priority;
    unsigned long long runtime, deadline, period;
    unsigned int util_min, util_max;
};

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; printf("PASS: "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Busy-count iterations for `ms` milliseconds. */
static unsigned long long busy_for(long long ms)
{
    long long end = now_ms() + ms;
    unsigned long long n = 0;
    for (;;) {
        for (int i = 0; i < 100000; i++)
            n++;
        if (now_ms() >= end)
            return n;
    }
}

struct report {
    int idx;
    unsigned long long count;
};

int main(void)
{
    printf("prio: priority scheduling checks (MuseOS 0.18.0)\n");

    errno = 0;
    int n0 = getpriority(PRIO_PROCESS, 0);
    CHECK(n0 == 0 && errno == 0, "getpriority default nice 0 (got %d)", n0);

    CHECK(setpriority(PRIO_PROCESS, 0, -5) == 0
          && getpriority(PRIO_PROCESS, 0) == -5,
          "setpriority -5 readback");
    int nn = nice(3);
    CHECK(nn == -2 && getpriority(PRIO_PROCESS, 0) == -2,
          "nice(+3) -> -2 (got %d)", nn);
    CHECK(setpriority(PRIO_PROCESS, 0, 99) == 0
          && getpriority(PRIO_PROCESS, 0) == 19,
          "setpriority clamps to 19");
    setpriority(PRIO_PROCESS, 0, 0);

    errno = 0;
    CHECK(getpriority(PRIO_PGRP, 0) == -1 && errno == EINVAL,
          "getpriority PRIO_PGRP -> EINVAL (no process groups)");
    errno = 0;
    CHECK(getpriority(PRIO_PROCESS, 999) == -1 && errno == ESRCH,
          "getpriority pid 999 -> ESRCH");

    CHECK(x_getscheduler(0) == SCHED_OTHER,
          "sched_getscheduler default OTHER");
    struct sched_param sp;
    sp.sched_priority = 10;
    CHECK(x_setscheduler(0, SCHED_RR, &sp) == 0
          && x_getscheduler(0) == SCHED_RR,
          "sched_setscheduler RR");
    struct sched_param got;
    got.sched_priority = -1;
    CHECK(x_getparam(0, &got) == 0 && got.sched_priority == 10,
          "sched_getparam RR prio 10 (got %d)", got.sched_priority);
    sp.sched_priority = 20;
    got.sched_priority = -1;
    CHECK(x_setparam(0, &sp) == 0
          && x_getparam(0, &got) == 0 && got.sched_priority == 20,
          "sched_setparam RR prio 20");
    sp.sched_priority = 0;
    errno = 0;
    CHECK(x_setscheduler(0, SCHED_FIFO, &sp) == -1 && errno == EINVAL,
          "SCHED_FIFO prio 0 -> EINVAL");
    sp.sched_priority = 5;
    errno = 0;
    CHECK(x_setscheduler(0, SCHED_OTHER, &sp) == -1 && errno == EINVAL,
          "SCHED_OTHER prio 5 -> EINVAL");
    sp.sched_priority = 1;
    errno = 0;
    CHECK(x_setscheduler(0, 99, &sp) == -1 && errno == EINVAL,
          "policy 99 -> EINVAL");
    errno = 0;
    CHECK(x_setscheduler(0, 6 /* SCHED_DEADLINE */, &sp) == -1
          && errno == EINVAL,
          "SCHED_DEADLINE -> EINVAL");
    sp.sched_priority = 0;
    CHECK(x_setscheduler(0, SCHED_OTHER, &sp) == 0
          && x_getscheduler(0) == SCHED_OTHER,
          "back to SCHED_OTHER");
    CHECK(sched_get_priority_max(SCHED_RR) == 99
          && sched_get_priority_min(SCHED_RR) == 1
          && sched_get_priority_max(SCHED_OTHER) == 0,
          "sched_get_priority_max/min");
    /* sched_setattr/getattr: the path musl pthread uses. */
    struct sched_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    attr.policy = SCHED_RR;
    attr.priority = 7;
    attr.nice = -3;
    CHECK(syscall(SYS_sched_setattr, 0, &attr, 0) == 0
          && x_getscheduler(0) == SCHED_RR
          && getpriority(PRIO_PROCESS, 0) == -3,
          "sched_setattr RR7 nice-3");
    struct sched_attr back;
    memset(&back, 0, sizeof(back));
    CHECK(syscall(SYS_sched_getattr, 0, &back, sizeof(back), 0) == 0
          && back.policy == SCHED_RR && back.priority == 7
          && back.nice == -3,
          "sched_getattr readback");
    memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    attr.policy = SCHED_OTHER;
    attr.nice = 0;
    syscall(SYS_sched_setattr, 0, &attr, 0);
    struct timespec ts;
    CHECK(sched_rr_get_interval(0, &ts) == 0
          && ts.tv_sec == 0 && ts.tv_nsec == 50000000,
          "sched_rr_get_interval 50ms");

    cpu_set_t orig, one, empty;
    CPU_ZERO(&orig);
    CHECK(sched_getaffinity(0, sizeof(orig), &orig) == 0
          && CPU_COUNT(&orig) >= 1,
          "sched_getaffinity mask has %d CPU(s)", CPU_COUNT(&orig));
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    CHECK(sched_setaffinity(0, sizeof(one), &one) == 0,
          "sched_setaffinity CPU0 only");
    sched_yield();
    CHECK(sched_getcpu() == 0, "running on CPU0 after affinity (cpu %d)",
          sched_getcpu());
    CPU_ZERO(&empty);
    errno = 0;
    CHECK(sched_setaffinity(0, sizeof(empty), &empty) == -1
          && errno == EINVAL,
          "sched_setaffinity empty mask -> EINVAL");
    sched_setaffinity(0, sizeof(orig), &orig);

    /* fork inherits nice. */
    setpriority(PRIO_PROCESS, 0, -7);
    pid_t pid = fork();
    if (pid == 0)
        _exit(getpriority(PRIO_PROCESS, 0) == -7 ? 42 : 1);
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "fork child inherits nice -7");
    setpriority(PRIO_PROCESS, 0, 0);

    /* Measured share: nice -5/0/+5 pinned to CPU0, 2.5 s. */
    int fds[2];
    if (pipe(fds) != 0) {
        printf("FAIL: pipe\n");
        return 1;
    }
    const int nices[3] = { -5, 0, 5 };
    for (int i = 0; i < 3; i++) {
        pid = fork();
        if (pid == 0) {
            close(fds[0]);
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(0, &set);
            setpriority(PRIO_PROCESS, 0, nices[i]);
            sched_setaffinity(0, sizeof(set), &set);
            struct report r;
            r.idx = i;
            r.count = busy_for(2500);
            (void)!write(fds[1], &r, sizeof(r));
            _exit(0);
        }
    }
    close(fds[1]);
    unsigned long long counts[3] = { 0, 0, 0 };
    for (int i = 0; i < 3; i++) {
        struct report r;
        ssize_t gotb = 0;
        while (gotb < (ssize_t)sizeof(r)) {
            ssize_t k = read(fds[0], (char *)&r + gotb, sizeof(r) - gotb);
            if (k <= 0)
                break;
            gotb += k;
        }
        if (gotb == (ssize_t)sizeof(r) && r.idx >= 0 && r.idx < 3)
            counts[r.idx] = r.count;
    }
    close(fds[0]);
    while (waitpid(-1, &status, 0) > 0)
        ;
    printf("share counts: nice-5=%llu nice0=%llu nice+5=%llu\n",
           counts[0], counts[1], counts[2]);
    CHECK(counts[0] > counts[1] && counts[1] > counts[2] && counts[2] > 0,
          "share ordering hi > mid > lo");
    CHECK(counts[0] > 3 * counts[2],
          "share hi/lo > 3 (theory ~9.3)");
    CHECK(counts[1] * 10 > 17 * counts[2],
          "share mid/lo > 1.7 (theory ~3.1)");

    /* Strict RT priority: RR child vs nice -20 OTHER, same CPU. */
    if (pipe(fds) != 0) {
        printf("FAIL: pipe 2\n");
        return 1;
    }
    pid = fork(); /* OTHER nice -20 first, gets a head start */
    if (pid == 0) {
        close(fds[0]);
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(0, &set);
        setpriority(PRIO_PROCESS, 0, -20);
        sched_setaffinity(0, sizeof(set), &set);
        struct report r;
        r.idx = 0;
        r.count = busy_for(1500);
        (void)!write(fds[1], &r, sizeof(r));
        _exit(0);
    }
    usleep(100000);
    pid = fork(); /* RR prio 10 */
    if (pid == 0) {
        close(fds[0]);
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(0, &set);
        struct sched_param p;
        p.sched_priority = 10;
        x_setscheduler(0, SCHED_RR, &p);
        sched_setaffinity(0, sizeof(set), &set);
        struct report r;
        r.idx = 1;
        r.count = busy_for(1500);
        (void)!write(fds[1], &r, sizeof(r));
        _exit(0);
    }
    close(fds[1]);
    unsigned long long rt[2] = { 0, 0 };
    for (int i = 0; i < 2; i++) {
        struct report r;
        ssize_t gotb = 0;
        while (gotb < (ssize_t)sizeof(r)) {
            ssize_t k = read(fds[0], (char *)&r + gotb, sizeof(r) - gotb);
            if (k <= 0)
                break;
            gotb += k;
        }
        if (gotb == (ssize_t)sizeof(r) && r.idx >= 0 && r.idx < 2)
            rt[r.idx] = r.count;
    }
    close(fds[0]);
    while (waitpid(-1, &status, 0) > 0)
        ;
    printf("rt counts: OTHER nice-20=%llu RR10=%llu\n", rt[0], rt[1]);
    CHECK(rt[1] > 4 * rt[0] && rt[1] > 0,
          "SCHED_RR starves nice -20 OTHER on same CPU");

    printf("prio: %s %d/%d\n", passed == checks ? "PASS" : "FAIL",
           passed, checks);
    return passed == checks ? 0 : 1;
}
