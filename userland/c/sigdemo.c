/* sigdemo.c — signals + job control demo, MuseOS 0.20.0.
 *
 * Counted checks against unmodified musl: handler delivery with
 * siginfo/ucontext, masking/pending, SIG_IGN, default terminate,
 * stop/continue with waitpid WUNTRACED/WCONTINUED, SIGKILL on a
 * stopped process, SIGCHLD, alarm/setitimer, EINTR vs SA_RESTART,
 * sigsuspend, sigwait, process-group kill, setsid, tcgetpgrp,
 * SIGSEGV/SIGBUS handler recovery via siglongjmp, sigaltstack,
 * pthread_kill, pthread_cancel, robust mutex owner death, and
 * execve disposition reset. Run from sh (foreground job) so the
 * tcgetpgrp check has a foreground group to observe.
 *
 * Modes: `sigdemo` checks; `sigdemo sleep` pauses forever (job
 * control target for sh); `sigdemo execreset` is the exec target
 * of the disposition-reset check.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int pass, total;
static void check(const char *name, int ok) {
    total++;
    if (ok) pass++;
    printf("[sigdemo] %s %s\n", ok ? "ok  " : "FAIL", name);
    fflush(stdout);
}

static volatile sig_atomic_t got_usr1, got_usr2, got_chld, got_alrm;
static volatile sig_atomic_t info_signo, info_pid;
static pthread_t handler_thread;
static volatile sig_atomic_t handler_in_thread;

static void on_usr1(int sig) { (void)sig; got_usr1++; }
static void on_usr2(int sig) { (void)sig; got_usr2++; }
static void on_chld(int sig) { (void)sig; got_chld++; }
static void on_alrm(int sig) { (void)sig; got_alrm++; }
static void on_info(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    info_signo = sig;
    info_pid = si ? si->si_pid : -1;
    got_usr1++;
}
static void on_thread(int sig) {
    (void)sig;
    if (pthread_equal(pthread_self(), handler_thread))
        handler_in_thread = 1;
    got_usr1++;
}

static sigjmp_buf jump_buf;
static volatile sig_atomic_t jump_sig;
static void on_fault(int sig, siginfo_t *si, void *uc) {
    (void)si; (void)uc;
    jump_sig = sig;
    siglongjmp(jump_buf, 1);
}

static char alt_stack[16384];
static volatile sig_atomic_t alt_ok;
static void on_alt(int sig) {
    (void)sig;
    char local;
    alt_ok = (&local >= alt_stack && &local < alt_stack + sizeof alt_stack);
    got_usr2++;
}

static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* Wait (bounded) for a flag to become nonzero. */
static int wait_flag(volatile sig_atomic_t *flag, int timeout_ms) {
    for (int t = 0; t < timeout_ms; t += 10) {
        if (*flag) return 1;
        msleep(10);
    }
    return *flag != 0;
}

static int wait_status(pid_t pid, int options) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid(pid, &st, options);
    } while (r < 0 && errno == EINTR);
    return r < 0 ? -1 : st;
}

static void *thread_pause(void *arg) {
    (void)arg;
    handler_thread = pthread_self();
    while (!handler_in_thread) msleep(10);
    return NULL;
}

static void *thread_cancel(void *arg) {
    (void)arg;
    for (;;) {
        pthread_testcancel();
        msleep(20);
    }
    return NULL;
}

static pthread_mutex_t robust_mtx;
static void *thread_lock_die(void *arg) {
    (void)arg;
    pthread_mutex_lock(&robust_mtx);
    return NULL; /* exit holding the robust mutex */
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "sleep") == 0) {
        printf("sigdemo sleep: pid=%d pgid=%d pausing\n",
               (int)getpid(), (int)getpgrp());
        fflush(stdout);
        for (;;) pause();
    }
    if (argc > 1 && strcmp(argv[1], "execreset") == 0) {
        /* SIGUSR2 was SIG_IGN before exec (must survive);
         * SIGUSR1 had a handler (must revert to default). */
        raise(SIGUSR2);
        raise(SIGUSR1);
        _exit(5); /* reached only if reset failed */
    }

    printf("sigdemo: signals + job control checks (MuseOS 0.20.0)\n");
    struct sigaction sa;

    /* 1: handler delivery via raise */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    check("raise -> handler runs", got_usr1 == 1);

    /* 2: SA_SIGINFO siginfo contents */
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_info;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL);
    kill(getpid(), SIGUSR1);
    check("SA_SIGINFO si_signo/si_pid",
          info_signo == SIGUSR1 && info_pid == getpid() && got_usr1 == 2);

    /* 3: masking + pending + delivery on unblock */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr2;
    sigaction(SIGUSR2, &sa, NULL);
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, &old);
    raise(SIGUSR2);
    sigset_t pend;
    sigpending(&pend);
    int masked_ok = got_usr2 == 0 && sigismember(&pend, SIGUSR2) == 1;
    sigprocmask(SIG_SETMASK, &old, NULL);
    check("blocked signal pending, delivered on unblock",
          masked_ok && got_usr2 == 1);

    /* 4: SIG_IGN discards */
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    check("SIG_IGN discards", got_usr1 == 2);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    /* 5: negative cases */
    errno = 0;
    int r = kill(9999, SIGTERM);
    check("kill nonexistent -> ESRCH", r < 0 && errno == ESRCH);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    errno = 0;
    r = sigaction(SIGKILL, &sa, NULL);
    check("sigaction SIGKILL -> EINVAL", r < 0 && errno == EINVAL);

    /* 6: default terminate + WIFSIGNALED */
    pid_t pid = fork();
    if (pid == 0) { for (;;) pause(); }
    msleep(50);
    kill(pid, SIGTERM);
    int st = wait_status(pid, 0);
    check("SIGTERM default kill, WIFSIGNALED",
          WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);

    /* 7-9: stop / continue / kill-stopped */
    pid = fork();
    if (pid == 0) { for (;;) pause(); }
    msleep(50);
    kill(pid, SIGTSTP);
    st = wait_status(pid, WUNTRACED);
    check("SIGTSTP stop, WIFSTOPPED",
          WIFSTOPPED(st) && WSTOPSIG(st) == SIGTSTP);
    kill(pid, SIGCONT);
    st = wait_status(pid, WCONTINUED);
    check("SIGCONT, WIFCONTINUED", WIFCONTINUED(st));
    kill(pid, SIGSTOP);
    st = wait_status(pid, WUNTRACED);
    int stopped = WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP;
    kill(pid, SIGKILL);
    st = wait_status(pid, 0);
    check("SIGKILL on stopped process",
          stopped && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);

    /* 10: SIGCHLD handler */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_chld;
    sigaction(SIGCHLD, &sa, NULL);
    pid = fork();
    if (pid == 0) _exit(7);
    int chld_ok = wait_flag(&got_chld, 2000);
    st = wait_status(pid, 0);
    check("SIGCHLD handler + exit status",
          chld_ok && WIFEXITED(st) && WEXITSTATUS(st) == 7);
    signal(SIGCHLD, SIG_DFL);

    /* 11: alarm + pause EINTR */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alrm;
    sigaction(SIGALRM, &sa, NULL);
    alarm(1);
    errno = 0;
    r = pause();
    check("alarm(1) interrupts pause",
          r < 0 && errno == EINTR && got_alrm == 1);

    /* 12: setitimer 200 ms */
    struct itimerval it = { {0, 0}, {0, 200000} };
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0;
    r = pause();
    check("setitimer 200ms SIGALRM", r < 0 && errno == EINTR && got_alrm == 2);

    /* 13: EINTR on pipe read (no SA_RESTART) */
    int fds[2];
    pipe(fds);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    int before = got_usr1;
    pid = fork();
    if (pid == 0) { msleep(100); kill(getppid(), SIGUSR1); _exit(0); }
    char buf[8];
    errno = 0;
    ssize_t n = read(fds[0], buf, sizeof buf);
    int eintr_ok = n < 0 && errno == EINTR;
    wait_status(pid, 0);
    check("pipe read EINTR without SA_RESTART",
          eintr_ok && got_usr1 == before + 1);

    /* 14: SA_RESTART read completes with data */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);
    before = got_usr1;
    pid = fork();
    if (pid == 0) {
        msleep(100);
        kill(getppid(), SIGUSR1);
        msleep(100);
        if (write(fds[1], "x", 1) < 0) _exit(1);
        _exit(0);
    }
    n = read(fds[0], buf, sizeof buf);
    wait_status(pid, 0);
    check("SA_RESTART read returns data, handler ran",
          n == 1 && buf[0] == 'x' && got_usr1 == before + 1);
    close(fds[0]);
    close(fds[1]);

    /* 15: sigsuspend */
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, &old);
    before = got_usr1;
    pid = fork();
    if (pid == 0) { msleep(100); kill(getppid(), SIGUSR1); _exit(0); }
    sigset_t empty;
    sigemptyset(&empty);
    errno = 0;
    r = sigsuspend(&empty);
    int susp_ok = r < 0 && errno == EINTR && got_usr1 == before + 1;
    sigset_t cur;
    sigprocmask(SIG_SETMASK, NULL, &cur);
    susp_ok = susp_ok && sigismember(&cur, SIGUSR1) == 1; /* mask restored */
    sigprocmask(SIG_SETMASK, &old, NULL);
    wait_status(pid, 0);
    check("sigsuspend EINTR + mask restored", susp_ok);

    /* 16: sigwait consumes a blocked signal */
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, &old);
    before = got_usr2;
    raise(SIGUSR2);
    int waited = 0;
    r = sigwait(&set, &waited);
    sigprocmask(SIG_SETMASK, &old, NULL);
    check("sigwait returns signal, handler not run",
          r == 0 && waited == SIGUSR2 && got_usr2 == before);

    /* 17: process-group kill reaches the whole group */
    int pfds[2];
    pipe(pfds);
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        pid_t g = fork();
        if (g == 0) {
            /* Grandchild: report via pipe if TERM handler runs,
             * else die by default too; either way the pipe gets
             * a byte or EOF when both are gone. */
            for (;;) pause();
        }
        char b = 'r';
        if (write(pfds[1], &b, 1) < 0) _exit(1);
        for (;;) pause();
    }
    close(pfds[1]);
    char rb;
    n = read(pfds[0], &rb, 1);
    kill(-pid, SIGTERM); /* pgid == child pid after setpgid */
    st = wait_status(pid, 0);
    /* EOF once the grandchild is also dead (write end closed). */
    n = read(pfds[0], &rb, 1);
    close(pfds[0]);
    check("kill(-pgid) terminates whole group",
          WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM && n == 0);

    /* 18: setsid / getpgid / getsid */
    pid = fork();
    if (pid == 0) {
        int ok = setsid() == getpid() && getpgrp() == getpid()
              && getsid(0) == getpid() && getpgid(0) == getpid();
        _exit(ok ? 0 : 1);
    }
    st = wait_status(pid, 0);
    check("setsid makes session+group leader",
          WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* 19: foreground group is ours when run as an sh job */
    printf("[sigdemo] tcgetpgrp=%d getpgrp=%d pid=%d\n",
           (int)tcgetpgrp(0), (int)getpgrp(), (int)getpid());
    check("tcgetpgrp == getpgrp (foreground job)",
          tcgetpgrp(0) == getpgrp());

    /* 20: SIGSEGV handler recovery */
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    jump_sig = 0;
    if (sigsetjmp(jump_buf, 1) == 0) {
        volatile char *bad = (volatile char *)0x1000;
        (void)*bad;
        check("SIGSEGV handler recovery", 0);
    } else {
        check("SIGSEGV handler recovery", jump_sig == SIGSEGV);
    }

    /* 21: SIGBUS past-EOF mmap handler recovery */
    sigaction(SIGBUS, &sa, NULL);
    volatile int fd = open("/SIGBUS.TXT", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd >= 0) {
        if (write(fd, "0123456789", 10) < 0) { /* checked below */ }
        char *volatile map = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE, fd, 0);
        jump_sig = 0;
        if (map == MAP_FAILED) {
            check("SIGBUS handler recovery", 0);
        } else if (sigsetjmp(jump_buf, 1) == 0) {
            volatile char c = map[4096]; /* fully past EOF */
            (void)c;
            check("SIGBUS handler recovery", 0);
        } else {
            check("SIGBUS handler recovery", jump_sig == SIGBUS);
        }
        if (map != MAP_FAILED) munmap(map, 8192);
        close(fd);
        unlink("/SIGBUS.TXT");
    } else {
        check("SIGBUS handler recovery", 0);
    }

    /* 22: sigaltstack + SA_ONSTACK */
    stack_t ss = { alt_stack, 0, sizeof alt_stack };
    sigaltstack(&ss, NULL);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alt;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &sa, NULL);
    raise(SIGUSR2);
    check("SA_ONSTACK handler on alt stack", alt_ok == 1);
    stack_t disable = { NULL, SS_DISABLE, 0 };
    sigaltstack(&disable, NULL);

    /* 23: pthread_kill delivers to the target thread */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_thread;
    sigaction(SIGUSR1, &sa, NULL);
    pthread_t th;
    pthread_create(&th, NULL, thread_pause, NULL);
    msleep(100);
    pthread_kill(th, SIGUSR1);
    int tk_ok = wait_flag(&handler_in_thread, 2000);
    void *join_ret = NULL;
    pthread_join(th, &join_ret);
    check("pthread_kill handler in target thread", tk_ok);

    /* 24: pthread_cancel */
    pthread_create(&th, NULL, thread_cancel, NULL);
    msleep(100);
    pthread_cancel(th);
    join_ret = NULL;
    pthread_join(th, &join_ret);
    check("pthread_cancel joins as PTHREAD_CANCELED",
          join_ret == PTHREAD_CANCELED);

    /* 25: robust mutex owner death */
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
    pthread_mutex_init(&robust_mtx, &attr);
    pthread_create(&th, NULL, thread_lock_die, NULL);
    pthread_join(th, NULL);
    r = pthread_mutex_lock(&robust_mtx);
    int robust_ok = r == EOWNERDEAD;
    if (robust_ok) {
        pthread_mutex_consistent(&robust_mtx);
        pthread_mutex_unlock(&robust_mtx);
    }
    check("robust mutex EOWNERDEAD + consistent", robust_ok);

    /* 26: execve disposition reset (ignored stays, caught resets) */
    signal(SIGUSR2, SIG_IGN);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    pid = fork();
    if (pid == 0) {
        execl("/SIGDEMO.ELF", "sigdemo", "execreset", (char *)NULL);
        _exit(9);
    }
    st = wait_status(pid, 0);
    check("exec resets caught, keeps ignored",
          WIFSIGNALED(st) && WTERMSIG(st) == SIGUSR1);

    printf("sigdemo: %s %d/%d\n", pass == total ? "PASS" : "FAIL", pass, total);
    fflush(stdout);
    return pass == total ? 0 : 1;
}
