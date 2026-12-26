/* helloc.c — musl libc demo for MuseOS 0.12.0.
 *
 * A plain C program, statically linked against unmodified musl
 * 1.2.5 (static PIE), running on MuseOS through the kernel's
 * Linux x86_64 syscall compatibility layer. Exercises printf,
 * malloc, strings, qsort, TLS (__thread), argv/envp, time, uname,
 * errno, stat and directory reading. Prints a PASS count and
 * exits 0 only if every check passed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/utsname.h>

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static __thread int tls_counter = 41;

static int cmp_int(const void *a, const void *b)
{
    return *(const int *)a - *(const int *)b;
}

int main(int argc, char **argv)
{
    printf("hello from C + musl on MuseOS (pid %d)\n", (int)getpid());
    printf("printf: int=%d hex=%#x float=%.3f str=%s size=%zu\n",
           -42, 0xC0FFEE, 3.14159, "musl", sizeof(void *));

    /* argv / envp */
    printf("argc=%d argv[0]=%s\n", argc, argc > 0 ? argv[0] : "(none)");
    for (int i = 1; i < argc; i++)
        printf("argv[%d]=%s\n", i, argv[i]);
    const char *home = getenv("HOME");
    const char *museos = getenv("MUSEOS");
    printf("env HOME=%s MUSEOS=%s\n", home ? home : "(null)",
           museos ? museos : "(null)");
    CHECK(home && strcmp(home, "/") == 0, "getenv HOME");
    CHECK(museos && strcmp(museos, "0.15") == 0, "getenv MUSEOS");

    /* TLS: __thread variable must be per-thread storage via FS. */
    tls_counter++;
    CHECK(tls_counter == 42, "__thread tls_counter=%d", tls_counter);
    printf("tls: __thread counter = %d\n", tls_counter);

    /* malloc / realloc / calloc / free + string handling */
    char *buf = malloc(64);
    CHECK(buf != NULL, "malloc");
    strcpy(buf, "Muse");
    strcat(buf, "OS");
    CHECK(strcmp(buf, "MuseOS") == 0 && strlen(buf) == 6, "strcpy/strcat");
    buf = realloc(buf, 4096);
    CHECK(buf != NULL, "realloc");
    memset(buf, 'x', 4000);
    buf[4000] = '\0';
    CHECK(strlen(buf) == 4000, "realloc grow strlen=%zu", strlen(buf));
    free(buf);
    int *zeros = calloc(128, sizeof(int));
    CHECK(zeros && zeros[0] == 0 && zeros[127] == 0, "calloc zeroed");
    free(zeros);

    /* Larger allocation: forces mallocng mmap + mprotect path. */
    char *big = malloc(1024 * 1024);
    CHECK(big != NULL, "malloc 1MiB");
    if (big) {
        big[0] = 'A';
        big[1024 * 1024 - 1] = 'Z';
        CHECK(big[0] == 'A' && big[1024 * 1024 - 1] == 'Z', "1MiB touch");
        free(big);
    }

    /* qsort + snprintf + strtol */
    int nums[] = { 9, 3, 7, 1, 8, 2 };
    qsort(nums, 6, sizeof(int), cmp_int);
    CHECK(nums[0] == 1 && nums[5] == 9, "qsort");
    char line[64];
    int n = snprintf(line, sizeof(line), "%s=%d", "answer", 42);
    CHECK(n == 9 && strcmp(line, "answer=42") == 0, "snprintf: %s", line);
    CHECK(strtol("1234", NULL, 10) == 1234, "strtol");
    CHECK(strstr("hello musl world", "musl") != NULL, "strstr");

    /* time: realtime from RTC, monotonic from PIT ticks */
    time_t now = time(NULL);
    struct tm *tm = gmtime(&now);
    char tbuf[64];
    if (tm)
        strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S UTC", tm);
    else
        strcpy(tbuf, "(gmtime failed)");
    printf("time: %lld (%s)\n", (long long)now, tbuf);
    CHECK(now > 1700000000, "time() sane: %lld", (long long)now);
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
    printf("monotonic: %lld.%09ld s\n", (long long)ts.tv_sec, ts.tv_nsec);

    /* uname */
    struct utsname uts;
    CHECK(uname(&uts) == 0, "uname");
    printf("uname: %s %s %s\n", uts.sysname, uts.release, uts.machine);
    CHECK(strcmp(uts.sysname, "MuseOS") == 0, "uname sysname");

    /* isatty on the console */
    printf("isatty(1)=%d\n", isatty(1));
    CHECK(isatty(1) == 1, "isatty stdout");

    /* stat + opendir/readdir on the FAT root */
    struct stat st;
    CHECK(stat("README.TXT", &st) == 0 && st.st_size > 0,
          "stat README.TXT size=%lld", (long long)st.st_size);
    printf("stat README.TXT: size=%lld mode=%o\n",
           (long long)st.st_size, (unsigned)st.st_mode);
    DIR *dir = opendir("/");
    CHECK(dir != NULL, "opendir /");
    int entries = 0, saw_readme = 0;
    if (dir) {
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            entries++;
            if (strcmp(de->d_name, "README.TXT") == 0)
                saw_readme = 1;
        }
        closedir(dir);
    }
    printf("readdir /: %d entries\n", entries);
    CHECK(entries >= 5 && saw_readme, "readdir entries=%d", entries);

    /* Negative case: missing file must set errno = ENOENT. */
    errno = 0;
    FILE *missing = fopen("NOPE.TXT", "r");
    printf("fopen NOPE.TXT: %s (errno=%d)\n",
           missing ? "opened?!" : strerror(errno), errno);
    CHECK(missing == NULL && errno == ENOENT, "errno ENOENT=%d", errno);
    if (missing)
        fclose(missing);

    printf("helloc: PASS %d/%d\n", passed, checks);
    return passed == checks ? 0 : 1;
}
