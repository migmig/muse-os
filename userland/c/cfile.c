/* cfile.c — musl file IO + fork/pipe demo for MuseOS 0.12.0.
 *
 * Writes COUT.TXT with stdio, reads it back and verifies, checks
 * fseek/ftell, then forks: the child writes through a pipe and
 * exits 42, the parent reads the pipe and waitpid()s. Also checks
 * errno on a missing file. Prints a PASS count, exits 0 on success.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

int main(void)
{
    printf("cfile: stdio file IO + fork/pipe via musl (pid %d)\n",
           (int)getpid());

    /* Write a file with stdio. */
    FILE *f = fopen("COUT.TXT", "w");
    CHECK(f != NULL, "fopen COUT.TXT w: %s", strerror(errno));
    if (!f)
        return 1;
    int lines = 0;
    for (int i = 1; i <= 10; i++)
        lines += fprintf(f, "line %d: written by musl stdio\n", i) > 0;
    CHECK(lines == 10, "fprintf lines=%d", lines);
    CHECK(fclose(f) == 0, "fclose write");

    struct stat st;
    CHECK(stat("COUT.TXT", &st) == 0 && st.st_size > 100,
          "stat COUT.TXT size=%lld", (long long)st.st_size);
    printf("COUT.TXT: %lld bytes\n", (long long)st.st_size);

    /* Read it back, verify content, fseek/ftell. */
    f = fopen("COUT.TXT", "r");
    CHECK(f != NULL, "fopen COUT.TXT r");
    char buf[128];
    int read_lines = 0, saw_line10 = 0;
    while (f && fgets(buf, sizeof(buf), f)) {
        read_lines++;
        if (strstr(buf, "line 10:"))
            saw_line10 = 1;
    }
    CHECK(read_lines == 10 && saw_line10, "fgets lines=%d", read_lines);
    if (f) {
        CHECK(fseek(f, 0, SEEK_END) == 0, "fseek END");
        long size = ftell(f);
        CHECK(size == (long)st.st_size, "ftell=%ld vs stat=%lld",
              size, (long long)st.st_size);
        CHECK(fseek(f, 0, SEEK_SET) == 0, "fseek SET");
        char first[16] = {0};
        size_t got = fread(first, 1, 6, f);
        CHECK(got == 6 && memcmp(first, "line 1", 6) == 0,
              "fread first bytes: %.6s", first);
        fclose(f);
    }

    /* Negative case: missing file -> ENOENT. */
    errno = 0;
    FILE *missing = fopen("GHOST.TXT", "r");
    printf("fopen GHOST.TXT: %s (errno=%d)\n",
           missing ? "opened?!" : strerror(errno), errno);
    CHECK(missing == NULL && errno == ENOENT, "errno ENOENT");
    if (missing)
        fclose(missing);

    /* fork + pipe + waitpid. */
    int pipefd[2];
    CHECK(pipe(pipefd) == 0, "pipe: %s", strerror(errno));
    fflush(stdout);
    pid_t child = fork();
    CHECK(child >= 0, "fork: %s", strerror(errno));
    if (child == 0) {
        close(pipefd[0]);
        const char *msg = "hello from musl child";
        ssize_t w = write(pipefd[1], msg, strlen(msg));
        _exit(w == (ssize_t)strlen(msg) ? 42 : 1);
    }
    close(pipefd[1]);
    char pbuf[64] = {0};
    ssize_t total = 0, n;
    while ((n = read(pipefd[0], pbuf + total,
                     sizeof(pbuf) - 1 - (size_t)total)) > 0)
        total += n;
    close(pipefd[0]);
    printf("pipe from child (%d bytes): %s\n", (int)total, pbuf);
    CHECK(strcmp(pbuf, "hello from musl child") == 0, "pipe content");

    int status = 0;
    pid_t done = waitpid(child, &status, 0);
    printf("waitpid: child=%d status=%d exit=%d\n",
           (int)done, status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    CHECK(done == child && WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "waitpid exit 42");

    /* exec a sibling C program from the FAT disk and collect its
     * output through a pipe (dup2 + execl). WC.ELF counts the
     * lines/words/bytes of COUT.TXT: 10 lines. */
    int p2[2];
    CHECK(pipe(p2) == 0, "pipe2");
    fflush(stdout);
    pid_t wc = fork();
    if (wc == 0) {
        dup2(p2[1], 1);
        close(p2[0]);
        close(p2[1]);
        execl("WC.ELF", "wc", "COUT.TXT", (char *)NULL);
        _exit(127);
    }
    close(p2[1]);
    char wbuf[128] = {0};
    total = 0;
    while ((n = read(p2[0], wbuf + total,
                     sizeof(wbuf) - 1 - (size_t)total)) > 0)
        total += n;
    close(p2[0]);
    int wstatus = 0;
    waitpid(wc, &wstatus, 0);
    printf("exec WC.ELF COUT.TXT -> %s", wbuf);
    long wl = -1, ww = -1, wb = -1;
    CHECK(sscanf(wbuf, "%ld %ld %ld", &wl, &ww, &wb) == 3 &&
          wl == 10 && wb == (long)st.st_size,
          "wc output lines=%ld bytes=%ld", wl, wb);
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0, "wc exit 0");

    printf("cfile: PASS %d/%d\n", passed, checks);
    return passed == checks ? 0 : 1;
}
