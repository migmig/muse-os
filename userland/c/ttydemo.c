/* ttydemo.c — tty/pty + termios demo, MuseOS 0.21.0.
 *
 * Counted checks against unmodified musl: console termios
 * defaults, isatty, winsize, posix_openpt/grantpt/unlockpt/
 * ptsname, canonical editing (ERASE/KILL/WERASE/EOF) with
 * echo, TCSAFLUSH/tcflush, raw mode (cfmakeraw, no ISIG, no
 * echo), VMIN/VTIME, O_NONBLOCK EAGAIN, OPOST/ONLCR, SIGWINCH
 * on resize, ISIG ^C to a pty foreground group, a real sh
 * driven over a pty, SIGTTIN/SIGTTOU background gates,
 * master-close SIGHUP, slave/master EIO after peer close,
 * /dev/tty, and orphaned stopped process group SIGHUP.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int pass, total;
static void check(const char *name, int ok) {
    total++;
    if (ok) pass++;
    printf("[ttydemo] %s %s\n", ok ? "ok  " : "FAIL", name);
    fflush(stdout);
}

static volatile sig_atomic_t got_winch, got_int, got_hup;
static void on_winch(int s) { (void)s; got_winch++; }
static void on_int(int s) { (void)s; got_int++; }
static void on_hup(int s) { (void)s; got_hup++; }

/* Read until buf has `want` bytes or timeout; returns count. */
static int read_upto(int fd, char *buf, int want, int timeout_ms) {
    int got = 0;
    while (got < want) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int r = poll(&pfd, 1, timeout_ms);
        if (r <= 0) break;
        int n = read(fd, buf + got, want - got);
        if (n <= 0) break;
        got += n;
    }
    buf[got] = 0;
    return got;
}

/* Read whatever is available within timeout into buf. */
static int read_avail(int fd, char *buf, int cap, int timeout_ms) {
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    if (poll(&pfd, 1, timeout_ms) <= 0) { buf[0] = 0; return 0; }
    int n = read(fd, buf, cap - 1);
    if (n < 0) n = 0;
    buf[n] = 0;
    return n;
}

static int wait_status(pid_t pid, int *status, int options, int timeout_ms) {
    for (int waited = 0; waited < timeout_ms; waited += 10) {
        pid_t r = waitpid(pid, status, options | WNOHANG);
        if (r == pid) return 1;
        if (r < 0) return -1;
        usleep(10000);
    }
    return 0;
}

static int open_pair(int *master, int *slave, char *name, size_t namesz) {
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0) return -1;
    if (grantpt(m) != 0 || unlockpt(m) != 0) { close(m); return -1; }
    char *pn = ptsname(m);
    if (!pn) { close(m); return -1; }
    snprintf(name, namesz, "%s", pn);
    int s = open(name, O_RDWR | O_NOCTTY);
    if (s < 0) { close(m); return -1; }
    *master = m;
    *slave = s;
    return 0;
}

int main(void) {
    printf("ttydemo: tty/pty + termios checks (MuseOS 0.21.0)\n");
    fflush(stdout);
    char buf[1024], name[64];

    /* ---- console tty ---- */
    check("isatty(0/1/2) on console",
          isatty(0) == 1 && isatty(1) == 1 && isatty(2) == 1);
    int pipefd[2];
    pipe(pipefd);
    check("isatty(pipe) == 0", isatty(pipefd[0]) == 0);
    struct termios tio;
    check("tcgetattr(pipe) ENOTTY",
          tcgetattr(pipefd[0], &tio) == -1 && errno == ENOTTY);
    close(pipefd[0]);
    close(pipefd[1]);

    check("tcgetattr(0) canonical+echo+ISIG defaults",
          tcgetattr(0, &tio) == 0 &&
          (tio.c_lflag & ICANON) && (tio.c_lflag & ECHO) &&
          (tio.c_lflag & ISIG) && tio.c_cc[VINTR] == 3 &&
          tio.c_cc[VEOF] == 4);
    struct winsize ws;
    check("TIOCGWINSZ console nonzero",
          ioctl(0, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0);

    /* ---- pty pair + canonical discipline ---- */
    int m, s;
    check("posix_openpt/grantpt/unlockpt/ptsname + slave open",
          open_pair(&m, &s, name, sizeof name) == 0 &&
          strncmp(name, "/dev/pts/", 9) == 0 && isatty(s) == 1);
    check("tcgetpgrp(slave) initially 0", tcgetpgrp(s) == 0);

    write(m, "helX\x7f" "lo\n", 8);
    int n = read_upto(s, buf, 6, 2000);
    check("canonical ERASE editing", n == 6 && strcmp(buf, "hello\n") == 0);
    n = read_avail(m, buf, sizeof buf, 500);
    if (strcmp(buf, "helX\b \blo\r\n") != 0) {
        printf("[ttydemo] echo bytes(%d):", n);
        for (int i = 0; i < n; i++) printf(" %02x", (unsigned char)buf[i]);
        printf("\n");
        fflush(stdout);
    }
    check("echo with erase sequence + ONLCR",
          n > 0 && strcmp(buf, "helX\b \blo\r\n") == 0);

    write(m, "abc\x15" "xy\n", 7); /* ^U kill, then xy */
    n = read_upto(s, buf, 3, 2000);
    check("canonical KILL (^U)", n == 3 && strcmp(buf, "xy\n") == 0);
    read_avail(m, buf, sizeof buf, 200); /* drain echo */

    write(m, "foo bar\x17" "baz\n", 12); /* ^W word erase */
    n = read_upto(s, buf, 8, 2000);
    check("canonical WERASE (^W)", n == 8 && strcmp(buf, "foo baz\n") == 0);
    read_avail(m, buf, sizeof buf, 200);

    write(m, "partial\x04", 8); /* ^D: partial line */
    n = read_upto(s, buf, 7, 2000);
    check("canonical EOF (^D) partial line",
          n == 7 && strcmp(buf, "partial") == 0);
    read_avail(m, buf, sizeof buf, 200);
    write(m, "\x04", 1); /* ^D on empty line: EOF */
    n = read(s, buf, sizeof buf);
    check("canonical EOF (^D) empty line reads 0", n == 0);

    /* TCSAFLUSH discards queued input */
    write(m, "junk\n", 5);
    tcgetattr(s, &tio);
    tcsetattr(s, TCSAFLUSH, &tio);
    read_avail(m, buf, sizeof buf, 200);
    write(m, "ok\n", 3);
    n = read_upto(s, buf, 3, 2000);
    check("TCSAFLUSH discards pending input",
          n == 3 && strcmp(buf, "ok\n") == 0);
    read_avail(m, buf, sizeof buf, 200);

    /* tcflush + tcdrain + tcsendbreak */
    write(m, "gone\n", 5);
    check("tcflush/tcdrain/tcsendbreak",
          tcflush(s, TCIFLUSH) == 0 && tcdrain(s) == 0 &&
          tcsendbreak(s, 0) == 0);
    read_avail(m, buf, sizeof buf, 200);
    write(m, "kept\n", 5);
    n = read_upto(s, buf, 5, 2000);
    check("input after tcflush is the new line",
          n == 5 && strcmp(buf, "kept\n") == 0);
    read_avail(m, buf, sizeof buf, 200);

    /* FIONREAD */
    int avail = -1;
    write(m, "abcd\n", 5);
    usleep(50000);
    ioctl(s, FIONREAD, &avail);
    check("FIONREAD counts canonical line", avail == 5);
    read_upto(s, buf, 5, 2000);
    read_avail(m, buf, sizeof buf, 200);

    /* ---- output processing ---- */
    write(s, "a\nb\n", 4);
    n = read_upto(m, buf, 6, 2000);
    check("OPOST/ONLCR slave write", n == 6 && strcmp(buf, "a\r\nb\r\n") == 0);

    /* ---- SIGWINCH ---- */
    signal(SIGWINCH, on_winch);
    tcsetpgrp(s, getpgrp());
    check("tcsetpgrp/tcgetpgrp on slave", tcgetpgrp(s) == getpgrp());
    struct winsize nws = { .ws_row = 33, .ws_col = 111 };
    ioctl(s, TIOCSWINSZ, &nws);
    usleep(100000);
    ioctl(s, TIOCGWINSZ, &ws);
    check("TIOCSWINSZ + SIGWINCH to fg group",
          got_winch >= 1 && ws.ws_row == 33 && ws.ws_col == 111);

    /* ---- raw mode ---- */
    struct termios raw;
    tcgetattr(s, &raw);
    cfmakeraw(&raw);
    tcsetattr(s, TCSANOW, &raw);
    write(m, "a\x03" "b", 3); /* ^C is data in raw mode */
    n = read_upto(s, buf, 3, 2000);
    check("raw mode: ^C delivered as byte, no signal",
          n == 3 && buf[0] == 'a' && buf[1] == 3 && buf[2] == 'b');
    n = read_avail(m, buf, sizeof buf, 200);
    check("raw mode: echo off", n == 0);

    write(s, "x\ny", 3);
    n = read_upto(m, buf, 3, 2000);
    check("raw mode: OPOST off", n == 3 && strcmp(buf, "x\ny") == 0);

    /* VMIN=0 VTIME=1: read times out returning 0 */
    tcgetattr(s, &raw);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 1;
    tcsetattr(s, TCSANOW, &raw);
    n = read(s, buf, sizeof buf);
    check("VMIN=0 VTIME=1 read timeout returns 0", n == 0);
    /* VMIN=2: waits for 2 bytes */
    raw.c_cc[VMIN] = 2;
    raw.c_cc[VTIME] = 0;
    tcsetattr(s, TCSANOW, &raw);
    write(m, "xy", 2);
    n = read_upto(s, buf, 2, 2000);
    check("VMIN=2 read", n == 2 && strcmp(buf, "xy") == 0);
    /* O_NONBLOCK */
    int fl = fcntl(s, F_GETFL);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    errno = 0;
    n = read(s, buf, sizeof buf);
    check("O_NONBLOCK read EAGAIN", n == -1 && errno == EAGAIN);
    fcntl(s, F_SETFL, fl);
    close(s);
    close(m);

    /* ---- ISIG ^C to pty foreground group ---- */
    check("open second pty for ISIG test",
          open_pair(&m, &s, name, sizeof name) == 0);
    pid_t pid = fork();
    if (pid == 0) {
        close(m); close(s);
        setsid();
        int cs = open(name, O_RDWR); /* acquires ctty */
        if (cs < 0) _exit(90);
        signal(SIGINT, on_int);
        /* Tell parent we are ready via slave write. */
        write(cs, "R", 1);
        for (int i = 0; i < 200 && !got_int; i++) usleep(10000);
        _exit(got_int ? 42 : 91);
    }
    close(s);
    n = read_upto(m, buf, 1, 3000);
    write(m, "\x03", 1); /* ^C */
    int status = 0;
    int w = wait_status(pid, &status, 0, 3000);
    check("ISIG ^C signals pty foreground group",
          n == 1 && w == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    close(m);

    /* ---- real sh over a pty ---- */
    check("open pty for sh test", open_pair(&m, &s, name, sizeof name) == 0);
    pid = fork();
    if (pid == 0) {
        close(m); close(s);
        setsid();
        int cs = open(name, O_RDWR);
        if (cs < 0) _exit(90);
        dup2(cs, 0);
        dup2(cs, 1);
        dup2(cs, 2);
        execl("/SH.ELF", "sh", (char *)0);
        _exit(91);
    }
    close(s);
    /* Wait for prompt, then drive it. */
    buf[0] = 0;
    for (int i = 0; i < 50 && !strstr(buf, "sh$"); i++) {
        int k = read_avail(m, buf + strlen(buf),
                           sizeof buf - strlen(buf), 200);
        if (k == 0) usleep(20000);
    }
    write(m, "echo hello-pty\n", 15);
    char out[2048];
    out[0] = 0;
    for (int i = 0; i < 50 && !strstr(out, "hello-pty\r\n"); i++) {
        int k = read_avail(m, out + strlen(out),
                           sizeof out - strlen(out), 200);
        if (k == 0) usleep(20000);
    }
    int sh_ok = strstr(out, "hello-pty") != NULL;
    write(m, "exit\n", 5);
    w = wait_status(pid, &status, 0, 3000);
    if (w != 1) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    check("sh over pty: prompt, echo builtin, exit",
          sh_ok && w == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(m);

    /* ---- SIGTTIN: background read stops ---- */
    check("open pty for SIGTTIN test",
          open_pair(&m, &s, name, sizeof name) == 0);
    tcsetpgrp(s, getpgrp()); /* parent group is foreground */
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0); /* own group, background */
        char b[16];
        int k = read(s, b, sizeof b); /* SIGTTIN stop, then fg */
        _exit(k == 5 && memcmp(b, "data\n", 5) == 0 ? 42 : 91);
    }
    setpgid(pid, pid);
    w = wait_status(pid, &status, WUNTRACED, 3000);
    int ttin_ok = w == 1 && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTIN;
    check("background slave read stops with SIGTTIN", ttin_ok);
    /* Foreground it, continue, feed input. Block SIGTTOU so
     * reclaiming the tty afterwards does not stop us. */
    sigset_t set, oldset;
    sigemptyset(&set);
    sigaddset(&set, SIGTTOU);
    sigprocmask(SIG_BLOCK, &set, &oldset);
    tcsetpgrp(s, pid);
    kill(pid, SIGCONT);
    write(m, "data\n", 5);
    w = wait_status(pid, &status, 0, 3000);
    check("SIGTTIN job completes after fg + SIGCONT",
          w == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    tcsetpgrp(s, getpgrp());
    sigprocmask(SIG_SETMASK, &oldset, NULL);
    close(s);
    close(m);

    /* ---- SIGTTOU: TOSTOP background write stops ---- */
    check("open pty for SIGTTOU test",
          open_pair(&m, &s, name, sizeof name) == 0);
    tcgetattr(s, &tio);
    tio.c_lflag |= TOSTOP;
    tcsetattr(s, TCSANOW, &tio);
    tcsetpgrp(s, getpgrp());
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        int k = write(s, "bg-out\n", 7); /* SIGTTOU stop, then fg */
        _exit(k == 7 ? 42 : 91);
    }
    setpgid(pid, pid);
    w = wait_status(pid, &status, WUNTRACED, 3000);
    int ttou_ok = w == 1 && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTOU;
    check("TOSTOP background write stops with SIGTTOU", ttou_ok);
    sigprocmask(SIG_BLOCK, &set, &oldset);
    tcsetpgrp(s, pid);
    kill(pid, SIGCONT);
    w = wait_status(pid, &status, 0, 3000);
    n = read_avail(m, buf, sizeof buf, 500);
    check("SIGTTOU job write lands after fg + SIGCONT",
          w == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 42 &&
          strstr(buf, "bg-out") != NULL);
    tcsetpgrp(s, getpgrp());
    sigprocmask(SIG_SETMASK, &oldset, NULL);
    close(s);
    close(m);

    /* ---- master close: SIGHUP to ctty fg group ---- */
    check("open pty for hangup test",
          open_pair(&m, &s, name, sizeof name) == 0);
    pid = fork();
    if (pid == 0) {
        close(m); close(s);
        setsid();
        int cs = open(name, O_RDWR); /* ctty, fg = own group */
        if (cs < 0) _exit(90);
        signal(SIGHUP, on_hup);
        write(cs, "R", 1);
        for (int i = 0; i < 300 && !got_hup; i++) usleep(10000);
        _exit(got_hup ? 42 : 91);
    }
    close(s);
    n = read_upto(m, buf, 1, 3000);
    close(m); /* hangup */
    w = wait_status(pid, &status, 0, 3000);
    check("master close delivers SIGHUP to fg group",
          n == 1 && w == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 42);

    /* ---- EIO after peer close ---- */
    check("open pty for EIO test", open_pair(&m, &s, name, sizeof name) == 0);
    close(m);
    errno = 0;
    n = read(s, buf, sizeof buf);
    check("slave read after master close is EIO", n == -1 && errno == EIO);
    close(s);
    check("open pty for master EIO test",
          open_pair(&m, &s, name, sizeof name) == 0);
    close(s);
    errno = 0;
    n = read(m, buf, sizeof buf);
    check("master read after slave close is EIO", n == -1 && errno == EIO);
    close(m);

    /* ---- /dev/tty via controlling tty ---- */
    check("open pty for /dev/tty test",
          open_pair(&m, &s, name, sizeof name) == 0);
    pid = fork();
    if (pid == 0) {
        close(m); close(s);
        setsid();
        int cs = open(name, O_RDWR);
        if (cs < 0) _exit(90);
        int tty = open("/dev/tty", O_RDWR);
        if (tty < 0) _exit(91);
        if (tcgetsid(tty) != getpid()) _exit(92);
        write(tty, "via-dev-tty\n", 12);
        _exit(42);
    }
    close(s);
    w = wait_status(pid, &status, 0, 3000);
    n = read_avail(m, buf, sizeof buf, 500);
    check("/dev/tty opens controlling tty, tcgetsid",
          w == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 42 &&
          strstr(buf, "via-dev-tty") != NULL);
    close(m);

    /* ---- orphaned stopped group gets SIGHUP+SIGCONT ---- */
    int opipe[2];
    pipe(opipe);
    pid = fork();
    if (pid == 0) {
        /* Intermediate: fork grandchild in its own group,
         * wait until it is stopped, then exit (orphaning it). */
        pid_t g = fork();
        if (g == 0) {
            setpgid(0, 0);
            signal(SIGHUP, on_hup);
            kill(getpid(), SIGTSTP); /* stop; orphan HUP+CONT wakes */
            char c = got_hup ? 'H' : '?';
            write(opipe[1], &c, 1);
            _exit(got_hup ? 42 : 91);
        }
        setpgid(g, g);
        int st;
        waitpid(g, &st, WUNTRACED); /* grandchild stopped */
        _exit(0); /* orphan the stopped group */
    }
    close(opipe[1]);
    w = wait_status(pid, &status, 0, 3000);
    n = read_upto(opipe[0], buf, 1, 3000);
    check("orphaned stopped group gets SIGHUP + SIGCONT",
          w == 1 && n == 1 && buf[0] == 'H');
    close(opipe[0]);

    printf("ttydemo: %s %d/%d\n", pass == total ? "PASS" : "FAIL", pass, total);
    fflush(stdout);
    return pass == total ? 0 : 1;
}
