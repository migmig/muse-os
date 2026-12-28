/* paths.c — cwd/dirfd + execve envp demo for MuseOS 0.16.0.
 *
 * Unmodified musl 1.2.5 (static PIE) on MuseOS. Checks, each
 * printed PASS/FAIL, exit code reflects the result:
 *   - chdir/getcwd round-trips, "." / ".." normalisation, root
 *     clamping (a relative path cannot escape above "/")
 *   - relative stat/open against the cwd
 *   - negative: chdir to a missing dir (ENOENT), chdir onto a
 *     file (ENOTDIR), openat through a file fd (ENOTDIR) and a
 *     bad fd (EBADF)
 *   - openat(dirfd, ...) incl. "../" out of the dirfd, fchdir,
 *     mkdirat/fstatat/unlinkat(AT_REMOVEDIR)
 *   - fork inherits the cwd
 *   - execve envp: the child sees the caller's variables, a
 *     caller value overrides the kernel default per key, and
 *     unset keys still get defaults (merge rule)
 *   - LD_LIBRARY_PATH actually steers ld-musl: dynbar fails
 *     with the default path (libbar.so is not in /lib) and runs
 *     with LD_LIBRARY_PATH=/alt (where libbar.so lives)
 *   - oversized envp is refused with E2BIG, image untouched
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; printf("PASS: "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static int cwd_is(const char *want)
{
    char buf[256];
    return getcwd(buf, sizeof buf) != NULL && strcmp(buf, want) == 0;
}

/* Run a child that execs `path` with `envp`; return its exit
 * code, or -1 when fork/wait failed. */
static int run_exec(const char *path, char *const argv[], char *const envp[])
{
    pid_t pid = fork();
    if (pid == 0) {
        execve(path, argv, envp);
        _exit(126);
    }
    if (pid < 0)
        return -1;
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

int main(int argc, char **argv)
{
    /* envchild mode: re-exec'd by the envp check below. */
    if (argc > 1 && strcmp(argv[1], "envchild") == 0) {
        const char *test = getenv("MUSE_TEST");
        const char *home = getenv("HOME");
        const char *ld = getenv("LD_LIBRARY_PATH");
        const char *ver = getenv("MUSEOS");
        printf("envchild: MUSE_TEST=%s HOME=%s LD_LIBRARY_PATH=%s MUSEOS=%s\n",
               test ? test : "(null)", home ? home : "(null)",
               ld ? ld : "(null)", ver ? ver : "(null)");
        int ok = test && strcmp(test, "hello42") == 0
              && home && strcmp(home, "/custom") == 0
              && ld && strcmp(ld, "/lib") == 0
              && ver && strcmp(ver, "0.16") == 0;
        return ok ? 42 : 41;
    }

    printf("paths: cwd/dirfd/envp demo\n");

    CHECK(chdir("/") == 0 && cwd_is("/"), "chdir / + getcwd == /");
    CHECK(chdir("/lib") == 0 && cwd_is("/lib"), "chdir /lib + getcwd == /lib");

    struct stat st;
    CHECK(stat("libfoo.so", &st) == 0 && st.st_size > 0,
          "relative stat libfoo.so in cwd (size %lld)",
          (long long)st.st_size);

    CHECK(chdir("..") == 0 && cwd_is("/"), "chdir .. back to /");
    CHECK(chdir("lib/../lib") == 0 && cwd_is("/lib"),
          "chdir lib/../lib normalises to /lib");
    CHECK(chdir("../..") == 0 && cwd_is("/"),
          "chdir ../.. clamps at root");

    errno = 0;
    CHECK(chdir("/no-such-dir") == -1 && errno == ENOENT,
          "chdir missing dir -> ENOENT");
    errno = 0;
    CHECK(chdir("/README.TXT") == -1 && errno == ENOTDIR,
          "chdir onto a file -> ENOTDIR");

    int dirfd = open("/lib", O_RDONLY | O_DIRECTORY);
    int f = dirfd >= 0 ? openat(dirfd, "libfoo.so", O_RDONLY) : -1;
    int ok = f >= 0 && fstat(f, &st) == 0 && st.st_size > 0;
    CHECK(ok, "openat(dirfd, libfoo.so) + fstat size > 0");
    if (f >= 0)
        close(f);

    f = dirfd >= 0 ? openat(dirfd, "../README.TXT", O_RDONLY) : -1;
    char head[7] = {0};
    ok = f >= 0 && read(f, head, 6) == 6 && strcmp(head, "MuseOS") == 0;
    CHECK(ok, "openat(dirfd, ../README.TXT) reads MuseOS...");
    if (f >= 0)
        close(f);

    f = openat(AT_FDCWD, "README.TXT", O_RDONLY);
    CHECK(f >= 0, "openat(AT_FDCWD, README.TXT) from cwd /");
    int filefd = f;

    errno = 0;
    CHECK(filefd >= 0 && openat(filefd, "x", O_RDONLY) == -1
              && errno == ENOTDIR,
          "openat(file fd, x) -> ENOTDIR");
    errno = 0;
    CHECK(openat(15, "x", O_RDONLY) == -1 && errno == EBADF,
          "openat(bad fd, x) -> EBADF");
    if (filefd >= 0)
        close(filefd);

    CHECK(dirfd >= 0 && fchdir(dirfd) == 0 && cwd_is("/lib"),
          "fchdir(dirfd) -> cwd /lib");
    if (dirfd >= 0)
        close(dirfd);
    chdir("/");

    /* mkdirat/fstatat/unlinkat round-trip in a fresh directory. */
    errno = 0;
    ok = mkdir("/pathdir", 0755) == 0;
    if (!ok) printf("paths: mkdir errno %d\n", errno);
    int pdir = ok ? open("/pathdir", O_RDONLY | O_DIRECTORY) : -1;
    int wf = pdir >= 0
        ? openat(pdir, "A.TXT", O_CREAT | O_WRONLY, 0644) : -1;
    if (wf >= 0) {
        ok = write(wf, "hi", 2) == 2;
        close(wf);
    } else {
        ok = 0;
    }
    if (!ok) printf("paths: create/write step failed (pdir %d wf %d errno %d)\n",
                    pdir, wf, errno);
    errno = 0;
    ok = ok && pdir >= 0 && fstatat(pdir, "A.TXT", &st, 0) == 0
        && st.st_size == 2;
    if (!ok) printf("paths: fstatat step failed errno %d size %lld\n",
                    errno, (long long)st.st_size);
    errno = 0;
    ok = ok && pdir >= 0 && unlinkat(pdir, "A.TXT", 0) == 0;
    if (!ok) printf("paths: unlinkat step failed errno %d\n", errno);
    if (pdir >= 0)
        close(pdir);
    errno = 0;
    ok = ok && unlinkat(AT_FDCWD, "/pathdir", AT_REMOVEDIR) == 0;
    if (!ok) printf("paths: rmdir step failed errno %d\n", errno);
    CHECK(ok, "mkdir + openat create + fstatat + unlinkat + rmdir");

    /* fork inherits the cwd. */
    chdir("/lib");
    pid_t pid = fork();
    if (pid == 0)
        _exit(cwd_is("/lib") ? 7 : 8);
    int status = 0;
    ok = pid > 0 && waitpid(pid, &status, 0) == pid
        && WIFEXITED(status) && WEXITSTATUS(status) == 7;
    CHECK(ok, "fork child inherits cwd /lib");
    chdir("/");

    /* execve envp: caller vars + per-key override + defaults. */
    char *env_argv[] = { "paths", "envchild", NULL };
    char *env_envp[] = { "MUSE_TEST=hello42", "HOME=/custom", NULL };
    int code = run_exec("/paths.elf", env_argv, env_envp);
    CHECK(code == 42, "execve envp merged (child exit %d, want 42)", code);

    /* LD_LIBRARY_PATH steers ld-musl's search. */
    char *bar_argv[] = { "dynbar", NULL };
    char *empty_envp[] = { NULL };
    code = run_exec("/dynbar.elf", bar_argv, empty_envp);
    CHECK(code == 127, "dynbar default LD path fails (exit %d, want 127)",
          code);
    char *alt_envp[] = { "LD_LIBRARY_PATH=/alt", NULL };
    code = run_exec("/dynbar.elf", bar_argv, alt_envp);
    CHECK(code == 0, "dynbar LD_LIBRARY_PATH=/alt runs (exit %d, want 0)",
          code);

    /* Oversized envp: E2BIG, and we are still alive to say so. */
    static char big_env[40][16];
    char *big_envp[41];
    for (int i = 0; i < 40; i++) {
        snprintf(big_env[i], sizeof big_env[i], "K%d=v", i);
        big_envp[i] = big_env[i];
    }
    big_envp[40] = NULL;
    errno = 0;
    int rc = execve("/paths.elf", env_argv, big_envp);
    CHECK(rc == -1 && errno == E2BIG,
          "execve with 40 env entries -> E2BIG");

    printf("paths: %s %d/%d checks passed\n",
           passed == checks ? "PASS" : "FAIL", passed, checks);
    return passed == checks ? 0 : 1;
}
