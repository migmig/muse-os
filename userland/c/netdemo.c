/* netdemo.c — sockets demo for MuseOS 0.12.0 (musl + TCP/IP).
 *
 * A plain C program using the BSD socket API against unmodified
 * musl: getaddrinfo() (which reads the kernel-generated
 * /etc/resolv.conf and speaks DNS over a nonblocking UDP socket),
 * a hand-rolled UDP DNS query, TCP connect + HTTP GET, negative
 * cases (NXDOMAIN, ECONNREFUSED), and a one-shot TCP server mode
 * for hostfwd testing.
 *
 *   netdemo                     counted self-test (default)
 *   netdemo http <host> <port> <path>
 *   netdemo dns <name>
 *   netdemo serve <port>        accept one connection, reply HTTP
 *   netdemo dnsserve            UDP/53 test DNS server (see below)
 *
 * The default run exits 0 only if every check passed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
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

/* Resolve host:port with getaddrinfo, connect, HTTP GET, read to
 * EOF. Returns total bytes, first line copied to `line`. */
static int http_get(const char *host, const char *port, const char *path,
                    char *line, size_t line_cap)
{
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0) {
        printf("getaddrinfo(%s): %s\n", host, gai_strerror(gai));
        return -1;
    }
    char ipbuf[INET_ADDRSTRLEN];
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof ipbuf);
    printf("dns: %s -> %s\n", host, ipbuf);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        perror("connect");
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    struct sockaddr_in local;
    socklen_t llen = sizeof local;
    if (getsockname(fd, (struct sockaddr *)&local, &llen) == 0)
        printf("tcp: local port %d connected\n", ntohs(local.sin_port));
    freeaddrinfo(res);

    char req[512];
    int reqlen = snprintf(req, sizeof req,
        "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: MuseOS-netdemo\r\n"
        "Connection: close\r\n\r\n", path, host);
    if (send(fd, req, reqlen, 0) != reqlen) {
        perror("send");
        close(fd);
        return -1;
    }
    int total = 0;
    size_t line_len = 0;
    char buf[2048];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0) { perror("recv"); break; }
        if (n == 0) break;
        total += (int)n;
        for (ssize_t i = 0; i < n && line_len + 1 < line_cap; i++) {
            if (buf[i] == '\n') { line[line_len] = 0; goto have_line; }
            if (buf[i] != '\r') line[line_len++] = buf[i];
        }
    }
have_line:
    line[line_len < line_cap ? line_len : line_cap - 1] = 0;
    close(fd);
    return total;
}

/* Nameserver from /etc/resolv.conf (kernel-generated), with the
 * QEMU user-net default as fallback. */
static const char *nameserver(void)
{
    static char ns[INET_ADDRSTRLEN] = "10.0.2.3";
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof line, f)) {
            char addr[INET_ADDRSTRLEN];
            if (sscanf(line, "nameserver %15s", addr) == 1) {
                strcpy(ns, addr);
                break;
            }
        }
        fclose(f);
    }
    return ns;
}

/* Hand-rolled DNS A query over a UDP socket to the nameserver.
 * Returns 1 and fills ip_out on success. */
static int udp_dns(const char *name, char *ip_out, size_t cap)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    unsigned char query[512];
    memset(query, 0, sizeof query);
    query[0] = 0x4D; query[1] = 0x55;      /* id */
    query[2] = 0x01;                        /* RD */
    query[5] = 1;                           /* QDCOUNT */
    size_t o = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        query[o++] = (unsigned char)len;
        memcpy(query + o, p, len);
        o += len;
        p += len + (dot ? 1 : 0);
    }
    query[o++] = 0;
    query[o++] = 0; query[o++] = 1;         /* A */
    query[o++] = 0; query[o++] = 1;         /* IN */

    struct sockaddr_in dns = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = inet_addr(nameserver()),
    };
    if (sendto(fd, query, o, 0, (struct sockaddr *)&dns, sizeof dns) < 0) {
        perror("sendto dns");
        close(fd);
        return 0;
    }
    unsigned char ans[512];
    struct sockaddr_in from;
    socklen_t flen = sizeof from;
    ssize_t n = recvfrom(fd, ans, sizeof ans, 0,
                         (struct sockaddr *)&from, &flen);
    close(fd);
    if (n < 12) return 0;
    int qd = (ans[4] << 8) | ans[5];
    int an = (ans[6] << 8) | ans[7];
    printf("udp dns: %d answers from %s\n", an, inet_ntoa(from.sin_addr));
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        while (off < (size_t)n && ans[off]) {
            if ((ans[off] & 0xC0) == 0xC0) { off += 2; goto qdone; }
            off += ans[off] + 1;
        }
        off++;
    qdone:
        off += 4;
    }
    for (int i = 0; i < an; i++) {
        while (off < (size_t)n && ans[off]) {
            if ((ans[off] & 0xC0) == 0xC0) { off += 2; goto adone; }
            off += ans[off] + 1;
        }
        off++;
    adone:
        if (off + 10 > (size_t)n) return 0;
        int type = (ans[off] << 8) | ans[off + 1];
        int rdlen = (ans[off + 8] << 8) | ans[off + 9];
        off += 10;
        if (type == 1 && rdlen == 4 && off + 4 <= (size_t)n) {
            snprintf(ip_out, cap, "%d.%d.%d.%d",
                     ans[off], ans[off + 1], ans[off + 2], ans[off + 3]);
            return 1;
        }
        off += rdlen;
    }
    return 0;
}

static int serve_once(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons((unsigned short)port),
        .sin_addr.s_addr = INADDR_ANY,
    };
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind");
        return 1;
    }
    if (listen(fd, 4) < 0) { perror("listen"); return 1; }
    printf("netdemo serve: listening on port %d\n", port);
    fflush(stdout);
    struct sockaddr_in peer;
    socklen_t plen = sizeof peer;
    int c = accept(fd, (struct sockaddr *)&peer, &plen);
    if (c < 0) { perror("accept"); return 1; }
    printf("netdemo serve: connection from %s:%d\n",
           inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));
    char buf[1024];
    ssize_t n = recv(c, buf, sizeof buf - 1, 0);
    if (n > 0) {
        buf[n] = 0;
        printf("netdemo serve: request first line: %.60s\n", buf);
    }
    const char *body = "hello from MuseOS netdemo (TCP server)\n";
    char resp[512];
    int rlen = snprintf(resp, sizeof resp,
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
        strlen(body), body);
    send(c, resp, rlen, 0);
    close(c);
    close(fd);
    printf("netdemo serve: done\n");
    return 0;
}


/* DNS server for deterministic local testing: bind UDP/53 and
 * answer A/AAAA queries. example.com resolves to 10.0.2.2 /
 * fec0::2 (the QEMU host), localhost to 127.0.0.1 / ::1,
 * everything else NXDOMAIN.
 * Used with QEMU `-netdev user,dns=127.0.0.1` so the guest's own
 * resolver queries land here via loopback when slirp's upstream
 * DNS forwarding is unavailable. Runs until killed. */
static int dns_serve(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = INADDR_ANY,
    };
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind 53");
        return 1;
    }
    printf("netdemo dnsserve: listening on udp/53\n");
    fflush(stdout);
    for (;;) {
        unsigned char query[512];
        struct sockaddr_in from;
        socklen_t flen = sizeof from;
        ssize_t n = recvfrom(fd, query, sizeof query, 0,
                             (struct sockaddr *)&from, &flen);
        if (n < 12) continue;
        /* Decode the question name. */
        char name[256] = "";
        size_t o = 12, w = 0;
        while (o < (size_t)n && query[o]) {
            size_t len = query[o++];
            if (o + len > (size_t)n) break;
            if (w) name[w++] = '.';
            memcpy(name + w, query + o, len);
            w += len;
            name[w] = 0;
            o += len;
        }
        o++; /* root label */
        unsigned qtype = (o + 1 < (size_t)n)
            ? ((unsigned)query[o] << 8) | query[o + 1] : 1;
        size_t question_end = o + 4;
        if (question_end > (size_t)n) continue;
        int known = (strcmp(name, "example.com") == 0 ||
                     strcmp(name, "localhost") == 0) &&
                    (qtype == 1 || qtype == 28);
        unsigned char resp[512];
        memcpy(resp, query, question_end);
        resp[2] = 0x81; /* QR + RD */
        resp[3] = known ? 0x80 : 0x83; /* RA, rcode 0 / NXDOMAIN */
        resp[6] = 0;
        resp[7] = known ? 1 : 0; /* ANCOUNT */
        resp[8] = resp[9] = resp[10] = resp[11] = 0;
        size_t rlen = question_end;
        if (known) {
            resp[rlen++] = 0xC0; resp[rlen++] = 0x0C; /* name ptr */
            resp[rlen++] = 0; resp[rlen++] = (unsigned char)qtype;
            resp[rlen++] = 0; resp[rlen++] = 1;       /* IN */
            resp[rlen++] = 0; resp[rlen++] = 0;
            resp[rlen++] = 0; resp[rlen++] = 60;      /* TTL */
            if (qtype == 28) {
                resp[rlen++] = 0; resp[rlen++] = 16;  /* RDLEN */
                memset(resp + rlen, 0, 16);
                if (strcmp(name, "localhost") == 0) {
                    resp[rlen + 15] = 1;              /* ::1 */
                } else {
                    resp[rlen] = 0xFE; resp[rlen + 1] = 0xC0;
                    resp[rlen + 15] = 2;              /* fec0::2 */
                }
                rlen += 16;
            } else {
                resp[rlen++] = 0; resp[rlen++] = 4;   /* RDLEN */
                if (strcmp(name, "localhost") == 0) {
                    resp[rlen++] = 127; resp[rlen++] = 0;
                    resp[rlen++] = 0; resp[rlen++] = 1;
                } else {
                    resp[rlen++] = 10; resp[rlen++] = 0;
                    resp[rlen++] = 2; resp[rlen++] = 2;
                }
            }
        }
        printf("netdemo dnsserve: %s -> %s\n", name,
               known ? "10.0.2.2" : "NXDOMAIN");
        fflush(stdout);
        sendto(fd, resp, rlen, 0, (struct sockaddr *)&from, flen);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "dnsserve") == 0)
        return dns_serve();
    if (argc > 1 && strcmp(argv[1], "serve") == 0)
        return serve_once(argc > 2 ? atoi(argv[2]) : 8080);
    if (argc > 1 && strcmp(argv[1], "http") == 0) {
        char line[128] = "";
        int total = http_get(argc > 2 ? argv[2] : "example.com",
                             argc > 3 ? argv[3] : "80",
                             argc > 4 ? argv[4] : "/",
                             line, sizeof line);
        printf("http: %s (%d bytes)\n", line, total);
        return total > 0 ? 0 : 1;
    }
    if (argc > 1 && strcmp(argv[1], "dns") == 0) {
        char ip[INET_ADDRSTRLEN] = "";
        int ok = udp_dns(argc > 2 ? argv[2] : "example.com", ip, sizeof ip);
        printf("dns: %s -> %s\n", argc > 2 ? argv[2] : "example.com",
               ok ? ip : "(failed)");
        return ok ? 0 : 1;
    }

    printf("netdemo: musl sockets on MuseOS (pid %d)\n", (int)getpid());

    /* 1. UDP DNS by hand. */
    char ip[INET_ADDRSTRLEN] = "";
    int ok = udp_dns("example.com", ip, sizeof ip);
    CHECK(ok && ip[0], "udp dns example.com -> %s", ip);

    /* 2. getaddrinfo + TCP + HTTP GET (external, via slirp NAT). */
    char line[128] = "";
    int total = http_get("example.com", "80", "/", line, sizeof line);
    CHECK(total > 0, "tcp http example.com:80 %d bytes", total);
    CHECK(strstr(line, "200") != NULL, "http status line: %s", line);

    /* 3. Loopback TCP server+client in one process (fork). */
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(18080),
        .sin_addr.s_addr = inet_addr("127.0.0.1"),
    };
    int bound = listener >= 0 &&
        bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0 &&
        listen(listener, 2) == 0;
    CHECK(bound, "loopback listen 127.0.0.1:18080");
    pid_t pid = fork();
    if (pid == 0) {
        /* Child: accept and echo one message. */
        int c = accept(listener, NULL, NULL);
        if (c >= 0) {
            char buf[64];
            ssize_t n = recv(c, buf, sizeof buf, 0);
            if (n > 0) send(c, buf, n, 0);
            close(c);
        }
        _exit(c >= 0 ? 0 : 1);
    }
    int client = socket(AF_INET, SOCK_STREAM, 0);
    int connected = client >= 0 &&
        connect(client, (struct sockaddr *)&addr, sizeof addr) == 0;
    CHECK(connected, "loopback connect");
    const char *msg = "ping-over-tcp";
    char echo[64] = "";
    ssize_t got = -1;
    if (connected && send(client, msg, strlen(msg), 0) == (ssize_t)strlen(msg))
        got = recv(client, echo, sizeof echo - 1, 0);
    if (got > 0) echo[got] = 0;
    CHECK(got == (ssize_t)strlen(msg) && strcmp(echo, msg) == 0,
          "loopback echo: %s", echo);
    if (client >= 0) close(client);
    if (listener >= 0) close(listener);
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "loopback server child exit %d", WEXITSTATUS(status));

    /* 4. Nonblocking connect + poll + SO_ERROR (musl resolver path). */
    int nb = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in gw = {
        .sin_family = AF_INET,
        .sin_port = htons(59999),
        .sin_addr.s_addr = inet_addr("10.0.2.2"),
    };
    errno = 0;
    int rc = connect(nb, (struct sockaddr *)&gw, sizeof gw);
    int inprogress = (rc == 0) || (rc < 0 && errno == EINPROGRESS);
    CHECK(inprogress, "nonblock connect rc=%d errno=%d", rc, errno);
    struct pollfd pfd = { .fd = nb, .events = POLLOUT };
    int pr = poll(&pfd, 1, 5000);
    int soerr = -1;
    socklen_t slen = sizeof soerr;
    getsockopt(nb, SOL_SOCKET, SO_ERROR, &soerr, &slen);
    CHECK(pr > 0 && soerr == ECONNREFUSED,
          "closed port 10.0.2.2:59999 refused (poll=%d so_error=%d)",
          pr, soerr);
    close(nb);

    /* 5. Blocking connect to a closed port -> ECONNREFUSED. */
    int bc = socket(AF_INET, SOCK_STREAM, 0);
    errno = 0;
    rc = connect(bc, (struct sockaddr *)&gw, sizeof gw);
    CHECK(rc < 0 && errno == ECONNREFUSED,
          "blocking connect refused errno=%d", errno);
    close(bc);

    /* 6. NXDOMAIN via getaddrinfo. */
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    int gai = getaddrinfo("nonexistent.invalid", "80", &hints, &res);
    CHECK(gai != 0, "getaddrinfo nonexistent.invalid fails (%s)",
          gai_strerror(gai));
    if (res) freeaddrinfo(res);

    printf("netdemo: %d/%d checks passed\n", passed, checks);
    return passed == checks ? 0 : 1;
}
