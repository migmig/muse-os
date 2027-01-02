/* netdemo6.c — IPv6 sockets demo for MuseOS 0.28.0 (musl).
 *
 * Plain C against unmodified musl: inet_pton/ntop, getaddrinfo
 * with AF_INET6, UDP6 and TCP6 over ::1 loopback, plus one-shot
 * server/client modes for guest-to-guest testing over the wire
 * (link-local or SLAAC global addresses).
 *
 *   netdemo6                      counted self-test (default)
 *   netdemo6 serve <port>         TCP6 accept one, echo a line
 *   netdemo6 connect <addr> <port> TCP6 connect, send, check echo
 *   netdemo6 udpserve <port>      UDP6 recv one, echo it back
 *   netdemo6 udpconnect <addr> <port> UDP6 send, check echo
 *
 * The default run exits 0 only if every check passed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; printf("ok   "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static void set_timeouts(int fd)
{
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static int make_addr(const char *text, int port, struct sockaddr_in6 *out)
{
    memset(out, 0, sizeof *out);
    out->sin6_family = AF_INET6;
    out->sin6_port = htons((unsigned short)port);
    return inet_pton(AF_INET6, text, &out->sin6_addr) == 1;
}

static int selftest(void)
{
    printf("netdemo6: musl IPv6 sockets on MuseOS (pid %d)\n", (int)getpid());

    /* 1-2. Address text conversion. */
    struct in6_addr a6;
    char buf[INET6_ADDRSTRLEN];
    int ok = inet_pton(AF_INET6, "fe80::5054:ff:fe12:3456", &a6) == 1
        && inet_ntop(AF_INET6, &a6, buf, sizeof buf) != NULL
        && strcmp(buf, "fe80::5054:ff:fe12:3456") == 0;
    CHECK(ok, "inet_pton/ntop fe80::5054:ff:fe12:3456 -> %s", buf);
    CHECK(inet_pton(AF_INET6, "fe80:::1", &a6) == 0,
          "inet_pton rejects fe80:::1");

    /* 3. getaddrinfo numeric + /etc/hosts localhost. */
    struct addrinfo hints = { .ai_family = AF_INET6, .ai_socktype = SOCK_DGRAM };
    struct addrinfo *res = NULL;
    int gai = getaddrinfo("::1", "9999", &hints, &res);
    ok = gai == 0 && res && res->ai_family == AF_INET6
        && res->ai_addrlen == sizeof(struct sockaddr_in6);
    CHECK(ok, "getaddrinfo ::1 AF_INET6 (gai=%d)", gai);
    if (res) freeaddrinfo(res);
    res = NULL;
    gai = getaddrinfo("localhost", NULL, &hints, &res);
    ok = gai == 0 && res && res->ai_family == AF_INET6;
    CHECK(ok, "getaddrinfo localhost AF_INET6 via /etc/hosts (gai=%d)", gai);
    if (res) freeaddrinfo(res);

    /* 4-7. UDP6 loopback echo between two sockets. */
    int server = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(server >= 0, "socket AF_INET6 SOCK_DGRAM");
    struct sockaddr_in6 bind_addr;
    make_addr("::1", 0, &bind_addr);
    ok = server >= 0
        && bind(server, (struct sockaddr *)&bind_addr, sizeof bind_addr) == 0;
    CHECK(ok, "bind [::1]:0");
    struct sockaddr_in6 local;
    socklen_t local_len = sizeof local;
    ok = server >= 0
        && getsockname(server, (struct sockaddr *)&local, &local_len) == 0
        && local.sin6_family == AF_INET6 && ntohs(local.sin6_port) != 0;
    CHECK(ok, "getsockname family/port (%d)", ok ? ntohs(local.sin6_port) : -1);
    if (server >= 0) set_timeouts(server);

    int client = socket(AF_INET6, SOCK_DGRAM, 0);
    if (client >= 0) set_timeouts(client);
    const char *ping = "udp6-loopback";
    ssize_t sent = client >= 0
        ? sendto(client, ping, strlen(ping), 0,
                 (struct sockaddr *)&local, sizeof local)
        : -1;
    char rbuf[64] = {0};
    struct sockaddr_in6 from;
    socklen_t from_len = sizeof from;
    ssize_t got = server >= 0
        ? recvfrom(server, rbuf, sizeof rbuf - 1, 0,
                   (struct sockaddr *)&from, &from_len)
        : -1;
    ok = sent == (ssize_t)strlen(ping) && got == sent
        && strcmp(rbuf, ping) == 0 && from.sin6_family == AF_INET6;
    char from_buf[INET6_ADDRSTRLEN] = "?";
    if (got > 0) inet_ntop(AF_INET6, &from.sin6_addr, from_buf, sizeof from_buf);
    CHECK(ok, "udp6 sendto/recvfrom ::1 echo (%s, %zd bytes)", from_buf, got);
    if (client >= 0) close(client);
    if (server >= 0) close(server);

    /* 8-11. TCP6 loopback: listen, fork a client, accept. */
    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    make_addr("::1", 0, &bind_addr);
    ok = listener >= 0
        && bind(listener, (struct sockaddr *)&bind_addr, sizeof bind_addr) == 0
        && listen(listener, 4) == 0;
    CHECK(ok, "tcp6 bind+listen [::1]:0");
    local_len = sizeof local;
    if (listener >= 0)
        getsockname(listener, (struct sockaddr *)&local, &local_len);
    int port = ntohs(local.sin6_port);
    if (listener >= 0) set_timeouts(listener);

    pid_t pid = fork();
    if (pid == 0) {
        int c = socket(AF_INET6, SOCK_STREAM, 0);
        if (c < 0) _exit(2);
        set_timeouts(c);
        struct sockaddr_in6 dst;
        make_addr("::1", port, &dst);
        if (connect(c, (struct sockaddr *)&dst, sizeof dst) < 0) _exit(3);
        const char *msg = "tcp6-hello";
        if (send(c, msg, strlen(msg), 0) != (ssize_t)strlen(msg)) _exit(4);
        char echo[64] = {0};
        ssize_t n = recv(c, echo, sizeof echo - 1, 0);
        _exit(n == (ssize_t)strlen(msg) && strcmp(echo, msg) == 0 ? 0 : 5);
    }
    struct sockaddr_in6 peer;
    socklen_t peer_len = sizeof peer;
    int conn = listener >= 0
        ? accept(listener, (struct sockaddr *)&peer, &peer_len)
        : -1;
    CHECK(conn >= 0 && peer.sin6_family == AF_INET6,
          "tcp6 accept from [::1] (family %d)", conn >= 0 ? peer.sin6_family : -1);
    char tbuf[64] = {0};
    ssize_t tn = conn >= 0 ? recv(conn, tbuf, sizeof tbuf - 1, 0) : -1;
    ok = tn == 10 && strcmp(tbuf, "tcp6-hello") == 0;
    CHECK(ok, "tcp6 recv payload (%s)", tbuf);
    if (conn >= 0) send(conn, tbuf, (size_t)tn, 0);
    struct sockaddr_in6 peername;
    socklen_t pn_len = sizeof peername;
    ok = conn >= 0
        && getpeername(conn, (struct sockaddr *)&peername, &pn_len) == 0
        && peername.sin6_family == AF_INET6;
    CHECK(ok, "tcp6 getpeername AF_INET6");
    if (conn >= 0) close(conn);
    if (listener >= 0) close(listener);
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "tcp6 client child echo round-trip (status %d)", status);

    printf("netdemo6: %s %d/%d\n", passed == checks ? "PASS" : "FAIL",
           passed, checks);
    return passed == checks ? 0 : 1;
}

static int serve_tcp(int port)
{
    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    if (listener < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in6 addr;
    make_addr("::", port, &addr);
    if (bind(listener, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind");
        return 1;
    }
    if (listen(listener, 4) < 0) { perror("listen"); return 1; }
    printf("netdemo6 serve: listening on [::]:%d\n", port);
    fflush(stdout);
    struct sockaddr_in6 peer;
    socklen_t peer_len = sizeof peer;
    int conn = accept(listener, (struct sockaddr *)&peer, &peer_len);
    if (conn < 0) { perror("accept"); return 1; }
    char peer_buf[INET6_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET6, &peer.sin6_addr, peer_buf, sizeof peer_buf);
    printf("netdemo6 serve: connection from [%s]:%d\n",
           peer_buf, ntohs(peer.sin6_port));
    char buf[256] = {0};
    ssize_t n = recv(conn, buf, sizeof buf - 1, 0);
    printf("netdemo6 serve: received %zd bytes: %s\n", n, buf);
    if (n > 0) send(conn, buf, (size_t)n, 0);
    close(conn);
    close(listener);
    printf("netdemo6 serve: done\n");
    return n > 0 ? 0 : 1;
}

static int connect_tcp(const char *addr_text, int port)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    set_timeouts(fd);
    struct sockaddr_in6 dst;
    if (!make_addr(addr_text, port, &dst)) {
        printf("netdemo6 connect: bad address %s\n", addr_text);
        return 1;
    }
    if (connect(fd, (struct sockaddr *)&dst, sizeof dst) < 0) {
        perror("connect");
        return 1;
    }
    struct sockaddr_in6 local;
    socklen_t local_len = sizeof local;
    getsockname(fd, (struct sockaddr *)&local, &local_len);
    char local_buf[INET6_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET6, &local.sin6_addr, local_buf, sizeof local_buf);
    printf("netdemo6 connect: [%s] -> [%s]:%d\n", local_buf, addr_text, port);
    const char *msg = "hello-over-ipv6";
    if (send(fd, msg, strlen(msg), 0) != (ssize_t)strlen(msg)) {
        perror("send");
        return 1;
    }
    char buf[256] = {0};
    ssize_t n = recv(fd, buf, sizeof buf - 1, 0);
    int ok = n == (ssize_t)strlen(msg) && strcmp(buf, msg) == 0;
    printf("netdemo6 connect: echo %s (%zd bytes: %s)\n",
           ok ? "ok" : "MISMATCH", n, buf);
    close(fd);
    return ok ? 0 : 1;
}

static int serve_udp(int port)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_in6 addr;
    make_addr("::", port, &addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind");
        return 1;
    }
    printf("netdemo6 udpserve: listening on [::]:%d\n", port);
    fflush(stdout);
    char buf[256] = {0};
    struct sockaddr_in6 from;
    socklen_t from_len = sizeof from;
    ssize_t n = recvfrom(fd, buf, sizeof buf - 1, 0,
                         (struct sockaddr *)&from, &from_len);
    char from_buf[INET6_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET6, &from.sin6_addr, from_buf, sizeof from_buf);
    printf("netdemo6 udpserve: %zd bytes from [%s]:%d: %s\n",
           n, from_buf, ntohs(from.sin6_port), buf);
    if (n > 0) sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&from, from_len);
    close(fd);
    printf("netdemo6 udpserve: done\n");
    return n > 0 ? 0 : 1;
}

static int connect_udp(const char *addr_text, int port)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    set_timeouts(fd);
    struct sockaddr_in6 dst;
    if (!make_addr(addr_text, port, &dst)) {
        printf("netdemo6 udpconnect: bad address %s\n", addr_text);
        return 1;
    }
    const char *msg = "udp6-hello";
    if (sendto(fd, msg, strlen(msg), 0, (struct sockaddr *)&dst, sizeof dst)
            != (ssize_t)strlen(msg)) {
        perror("sendto");
        return 1;
    }
    char buf[256] = {0};
    ssize_t n = recv(fd, buf, sizeof buf - 1, 0);
    int ok = n == (ssize_t)strlen(msg) && strcmp(buf, msg) == 0;
    printf("netdemo6 udpconnect: echo %s (%zd bytes: %s)\n",
           ok ? "ok" : "MISMATCH", n, buf);
    close(fd);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "serve") == 0)
        return serve_tcp(atoi(argv[2]));
    if (argc >= 4 && strcmp(argv[1], "connect") == 0)
        return connect_tcp(argv[2], atoi(argv[3]));
    if (argc >= 3 && strcmp(argv[1], "udpserve") == 0)
        return serve_udp(atoi(argv[2]));
    if (argc >= 4 && strcmp(argv[1], "udpconnect") == 0)
        return connect_udp(argv[2], atoi(argv[3]));
    return selftest();
}
