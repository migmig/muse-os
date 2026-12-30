/* pgcache.c — page cache / demand paging demo, MuseOS 0.19.0.
 *
 * Unmodified musl 1.2.5 (static PIE). Exercises the VM system
 * the kernel grew in 0.19.0:
 *   - demand paging: a 1 MiB file mapping faults in only the
 *     pages touched (counted via /proc/vmstat)
 *   - MAP_PRIVATE COW: stores never reach the file or a second
 *     private mapping
 *   - MAP_SHARED: stores visible to another process's mapping
 *     and to read() before msync, on disk after msync
 *   - fd write() coherence with a shared mapping
 *   - SIGBUS: touching a page fully past EOF kills the child
 *     with exit code 135; the partial last page zero-fills
 *   - fork COW: anonymous pages shared until written
 *   - cache eviction under pressure: a 2 MiB file (512 pages)
 *     streamed through a 256-page cache
 *   - mprotect PROT_NONE kills, raising it back works
 *   - brk/malloc demand pages and main-stack growth
 *
 * `pgcache verify` re-checks the shared-mapping file content
 * after a reboot (writeback really reached the disk).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; printf("PASS: "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define PAGE 4096
#define BIG_PAGES 256            /* 1 MiB */
#define PRESS_PAGES 512          /* 2 MiB, twice the cache */

struct vmstat {
    long long hits, misses, evictions, writebacks, disk_reads;
    long long demand, cow, sigbus;
};

static int read_vmstat(struct vmstat *v)
{
    /* Raw fd I/O into a static buffer: fopen/malloc would add
     * demand faults of its own between measurements. */
    static char buf[1024];
    int fd = open("/proc/vmstat", O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    memset(v, 0, sizeof(*v));
    for (char *line = buf; *line; ) {
        char key[64];
        long long val;
        if (sscanf(line, "%63s %lld", key, &val) == 2) {
            if (!strcmp(key, "cache_hits")) v->hits = val;
            else if (!strcmp(key, "cache_misses")) v->misses = val;
            else if (!strcmp(key, "cache_evictions")) v->evictions = val;
            else if (!strcmp(key, "cache_writebacks")) v->writebacks = val;
            else if (!strcmp(key, "cache_disk_reads")) v->disk_reads = val;
            else if (!strcmp(key, "demand_faults")) v->demand = val;
            else if (!strcmp(key, "cow_faults")) v->cow = val;
            else if (!strcmp(key, "sigbus_faults")) v->sigbus = val;
        }
        char *nl = strchr(line, '\n');
        if (!nl)
            break;
        line = nl + 1;
    }
    return 0;
}

/* Page p of the pattern files is filled with byte (p & 0xff),
 * with the first bytes holding the page number so a wrong-page
 * fault cannot pass unnoticed. */
static void fill_page(unsigned char *buf, int p)
{
    memset(buf, p & 0xff, PAGE);
    buf[0] = (unsigned char)(p & 0xff);
    buf[1] = (unsigned char)((p >> 8) & 0xff);
    buf[2] = 0xA5;
}

static int page_ok(const unsigned char *m, int p)
{
    return m[p * PAGE] == (p & 0xff)
        && m[p * PAGE + 1] == ((p >> 8) & 0xff)
        && m[p * PAGE + 2] == 0xA5
        && m[p * PAGE + PAGE - 1] == (p & 0xff);
}

static int make_pattern_file(const char *path, int pages)
{
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    unsigned char *buf = malloc(PAGE);
    for (int p = 0; p < pages; p++) {
        fill_page(buf, p);
        if (write(fd, buf, PAGE) != PAGE) {
            free(buf);
            close(fd);
            return -1;
        }
    }
    free(buf);
    return fd; /* left open, offset at end */
}

static int wait_code(pid_t pid)
{
    int st;
    if (waitpid(pid, &st, 0) < 0)
        return -1;
    /* 0.20.0: fault deaths report WIFSIGNALED; fold to the
     * shell convention 128+sig (SIGBUS -> 135, SIGSEGV -> 139). */
    if (WIFSIGNALED(st))
        return 128 + WTERMSIG(st);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}

/* Stack growth: ~24 frames of 4 KiB touched recursively. */
static volatile unsigned char stack_sink;
static int deep_stack(int depth)
{
    volatile unsigned char frame[PAGE];
    frame[0] = (unsigned char)depth;
    frame[PAGE - 1] = (unsigned char)(depth + 1);
    if (depth == 0) {
        stack_sink = frame[0];
        return frame[PAGE - 1];
    }
    int r = deep_stack(depth - 1);
    return r + frame[0];
}

int main(int argc, char **argv)
{
    printf("pgcache: page cache / demand paging checks (MuseOS 0.19.0)\n");

    if (argc > 1 && !strcmp(argv[1], "verify")) {
        /* After-reboot mode: the shared-mapping write from the
         * main run must be on disk (msync + exit writeback). */
        int fd = open("SHDATA.TXT", O_RDONLY);
        char buf[64] = {0};
        ssize_t n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;
        CHECK(n > 0 && strstr(buf, "shared-writeback-ok") != NULL,
              "verify: SHDATA.TXT persisted across reboot");
        if (fd >= 0)
            close(fd);
        printf("pgcache: %s %d/%d checks passed\n",
               passed == checks ? "PASS" : "FAIL", passed, checks);
        return passed == checks ? 0 : 1;
    }

    struct vmstat v0, v1;
    CHECK(read_vmstat(&v0) == 0, "/proc/vmstat readable");

    /* ---- demand paging: touch 4 of 256 pages ---- */
    int big = make_pattern_file("BIG.TXT", BIG_PAGES);
    CHECK(big >= 0, "created 1 MiB pattern file");
    unsigned char *m = mmap(NULL, BIG_PAGES * PAGE, PROT_READ,
                            MAP_PRIVATE, big, 0);
    CHECK(m != MAP_FAILED, "mmap 1 MiB MAP_PRIVATE");
    read_vmstat(&v0);
    volatile unsigned sum = m[0] + m[10 * PAGE] + m[100 * PAGE]
                          + m[255 * PAGE + PAGE - 1];
    (void)sum;
    read_vmstat(&v1);
    CHECK(page_ok(m, 0) && page_ok(m, 10) && page_ok(m, 100)
          && page_ok(m, 255), "touched pages have right contents");
    CHECK(v1.demand - v0.demand >= 4 && v1.demand - v0.demand <= 8,
          "only touched pages faulted in (demand +%lld)",
          v1.demand - v0.demand);
    /* Warm up the vmstat read path itself, then measure a pure
     * re-touch of already-resident pages. */
    read_vmstat(&v0);
    sum = m[0] + m[10 * PAGE] + m[100 * PAGE] + m[255 * PAGE];
    (void)sum;
    read_vmstat(&v0);
    sum = m[0] + m[10 * PAGE] + m[100 * PAGE] + m[255 * PAGE];
    (void)sum;
    read_vmstat(&v1);
    CHECK(v1.demand == v0.demand, "re-touch faults nothing (+%lld)",
          v1.demand - v0.demand);
    /* Second mapping of the same pages: cache hits, no disk. */
    unsigned char *m2 = mmap(NULL, BIG_PAGES * PAGE, PROT_READ,
                             MAP_PRIVATE, big, 0);
    read_vmstat(&v0);
    sum = m2[10 * PAGE] + m2[100 * PAGE];
    (void)sum;
    read_vmstat(&v1);
    CHECK(v1.hits > v0.hits && v1.disk_reads == v0.disk_reads,
          "second mapping served from cache (hits +%lld, disk +%lld)",
          v1.hits - v0.hits, v1.disk_reads - v0.disk_reads);
    munmap(m2, BIG_PAGES * PAGE);

    /* ---- MAP_PRIVATE COW ---- */
    unsigned char *priv = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE, big, 0);
    CHECK(priv != MAP_FAILED && page_ok(priv, 0),
          "private RW mapping reads file page");
    priv[100] = 0x5A;
    unsigned char byte = 0;
    pread(big, &byte, 1, 100);
    CHECK(priv[100] == 0x5A && byte != 0x5A,
          "private store does not reach the file");
    munmap(priv, PAGE);
    munmap(m, BIG_PAGES * PAGE);
    close(big);

    /* ---- MAP_SHARED across processes + writeback ---- */
    int sh = open("SHDATA.TXT", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(sh >= 0, "created shared file");
    char zeros[PAGE] = {0};
    write(sh, zeros, PAGE);
    unsigned char *shm = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                              MAP_SHARED, sh, 0);
    CHECK(shm != MAP_FAILED, "mmap MAP_SHARED");
    pid_t pid = fork();
    if (pid == 0) {
        int cfd = open("SHDATA.TXT", O_RDWR);
        unsigned char *cm = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, cfd, 0);
        if (cm == MAP_FAILED)
            _exit(3);
        memcpy(cm, "shared-writeback-ok", 20);
        _exit(0); /* no msync: exit writeback must flush it */
    }
    int code = wait_code(pid);
    CHECK(code == 0, "shared child wrote via its mapping (exit %d)", code);
    CHECK(memcmp(shm, "shared-writeback-ok", 20) == 0,
          "parent mapping sees child's shared store");
    char rbuf[32] = {0};
    pread(sh, rbuf, 20, 0);
    CHECK(memcmp(rbuf, "shared-writeback-ok", 20) == 0,
          "read() sees shared store (cache coherence)");
    /* fd write() coherence the other way. */
    pwrite(sh, "fd-write", 8, 100);
    CHECK(memcmp(shm + 100, "fd-write", 8) == 0,
          "shared mapping sees fd write()");
    CHECK(msync(shm, PAGE, MS_SYNC) == 0, "msync shared mapping");
    CHECK(msync((void *)0x12345000, PAGE, MS_SYNC) == -1
          && errno == ENOMEM, "msync unmapped -> ENOMEM");
    munmap(shm, PAGE);
    close(sh);

    /* ---- EOF: partial page zero-fills, past-EOF page SIGBUS ---- */
    int efd = open("EOF.TXT", O_RDWR | O_CREAT | O_TRUNC, 0644);
    char ebuf[5000];
    memset(ebuf, 'e', sizeof(ebuf));
    write(efd, ebuf, sizeof(ebuf));
    unsigned char *em = mmap(NULL, 3 * PAGE, PROT_READ, MAP_PRIVATE, efd, 0);
    CHECK(em != MAP_FAILED && em[4999] == 'e' && em[5000] == 0
          && em[PAGE + 1000] == 0,
          "partial last page zero-fills past EOF");
    pid = fork();
    if (pid == 0) {
        volatile unsigned char x = em[2 * PAGE]; /* fully past EOF */
        (void)x;
        _exit(0); /* must not reach here */
    }
    code = wait_code(pid);
    CHECK(code == 135, "past-EOF touch -> SIGBUS exit 135 (got %d)", code);
    munmap(em, 3 * PAGE);
    close(efd);

    /* ---- fork COW on anonymous memory ---- */
    unsigned char *anon = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(anon != MAP_FAILED, "mmap anonymous");
    memset(anon, 0x11, 4 * PAGE);
    pid = fork();
    if (pid == 0) {
        anon[0] = 0x22;
        anon[3 * PAGE] = 0x22;
        _exit(anon[0] == 0x22 ? 0 : 4);
    }
    code = wait_code(pid);
    CHECK(code == 0 && anon[0] == 0x11 && anon[3 * PAGE] == 0x11,
          "fork COW: child stores do not leak to parent");
    /* PROT_NONE: touch kills; raising protection revives. */
    CHECK(mprotect(anon, PAGE, PROT_NONE) == 0, "mprotect PROT_NONE");
    pid = fork();
    if (pid == 0) {
        volatile unsigned char x = anon[0];
        (void)x;
        _exit(0);
    }
    code = wait_code(pid);
    CHECK(code == 139, "PROT_NONE touch -> SIGSEGV death 139 (got %d)", code);
    CHECK(mprotect(anon, PAGE, PROT_READ | PROT_WRITE) == 0
          && anon[0] == 0x11,
          "mprotect back to RW, contents preserved");
    munmap(anon, 4 * PAGE);

    /* ---- cache pressure: stream 2 MiB through a 256-page cache ---- */
    int press = make_pattern_file("PRESS.TXT", PRESS_PAGES);
    CHECK(press >= 0, "created 2 MiB pressure file");
    unsigned char *pm = mmap(NULL, PRESS_PAGES * PAGE, PROT_READ,
                             MAP_PRIVATE, press, 0);
    CHECK(pm != MAP_FAILED, "mmap 2 MiB");
    read_vmstat(&v0);
    int all_ok = 1;
    for (int p = 0; p < PRESS_PAGES; p++)
        if (!page_ok(pm, p))
            all_ok = 0;
    read_vmstat(&v1);
    CHECK(all_ok, "all 512 streamed pages correct");
    CHECK(v1.evictions > v0.evictions,
          "cache evicted under pressure (+%lld evictions)",
          v1.evictions - v0.evictions);
    munmap(pm, PRESS_PAGES * PAGE);
    close(press);

    /* ---- malloc/brk demand + stack growth ---- */
    unsigned char *heap = malloc(1024 * 1024);
    CHECK(heap != NULL, "malloc 1 MiB");
    if (heap) {
        heap[0] = 1;
        heap[512 * 1024] = 2;
        heap[1024 * 1024 - 1] = 3;
        CHECK(heap[0] == 1 && heap[512 * 1024] == 2
              && heap[1024 * 1024 - 1] == 3,
              "sparse heap touches fault in correctly");
        free(heap);
    }
    CHECK(deep_stack(24) > 0, "main stack grows on demand (~100 KiB)");

    printf("pgcache: %s %d/%d checks passed\n",
           passed == checks ? "PASS" : "FAIL", passed, checks);
    return passed == checks ? 0 : 1;
}
