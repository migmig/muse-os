/* spawn.c — posix_spawn / rename / symlink demo, MuseOS 0.17.0.
 *
 * Unmodified musl 1.2.5 (static PIE). musl's posix_spawn clones
 * with CLONE_VM|CLONE_VFORK|SIGCHLD and runs file actions in the
 * child before execve; the kernel implements that clone as a
 * fork-copy on the prepared stack (documented deviation: no
 * shared VM, parent not suspended).
 *
 * Checks, each printed PASS/FAIL, exit code reflects result:
 *   - posix_spawn + file actions (stdin/stdout redirect to files)
 *   - posix_spawnp PATH search, missing program -> ENOENT
 *   - spawn envp + addchdir file action, SETSID/SETSIGMASK attrs
 *   - rename: same dir, overwrite, cross-directory, directory,
 *     open-file rename (same dir), renameat2 RENAME_NOREPLACE,
 *     negative cases (ENOENT/EISDIR/ENOTDIR/EEXIST)
 *   - symlink: absolute/relative/dir links, lstat vs stat,
 *     readlink, dangling link + O_CREAT through it, ELOOP loop,
 *     O_NOFOLLOW, O_CREAT|O_EXCL, unlink/rename of the link
 *     itself, symlinkat/readlinkat, hard link -> EPERM
 *
 * `spawn verify` re-checks the link + renamed file a previous
 * run left behind (reboot persistence proof).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <spawn.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/syscall.h>

extern char **environ;

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; printf("PASS: "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static int write_file(const char *path, const char *data)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, data, strlen(data));
    close(fd);
    return n == (ssize_t)strlen(data) ? 0 : -1;
}

static int read_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = 0;
    return (int)n;
}

static int content_is(const char *path, const char *want)
{
    char buf[256];
    return read_file(path, buf, sizeof buf) >= 0 && strcmp(buf, want) == 0;
}

static void cleanup(void)
{
    const char *files[] = {
        "/SPIN.TXT", "/SPOUT.TXT", "/SPOUT2.TXT", "/SPA.TXT", "/SPB.TXT",
        "/SPC.TXT", "/SPLINK.TXT", "/SPDANG.TXT", "/SPDNEW.TXT",
        "/SPLOOP1.TXT", "/SPLOOP2.TXT", "/SPREN.TXT", "/SPOLD.TXT",
        "/SPDIRLNK", "/BIN/SPREL.TXT", "/BIN/SPCHILD.TXT",
        "/BIN/SPC.TXT", "/SPDIR/SPF.TXT", "/SPDIR2/SPF.TXT",
        "/SPLINK2.TXT", NULL
    };
    for (int i = 0; files[i]; i++)
        unlink(files[i]);
    rmdir("/SPDIR");
    rmdir("/SPDIR2");
}

int main(int argc, char **argv)
{
    /* Child mode for the envp + addchdir spawn check. */
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        char cwd[128];
        const char *v = getenv("SPTEST");
        int ok = v && strcmp(v, "spawn42") == 0
              && getcwd(cwd, sizeof cwd) && strcmp(cwd, "/BIN") == 0;
        if (write_file("SPCHILD.TXT", ok ? "ok" : "bad") != 0)
            return 43;
        return ok ? 42 : 41;
    }
    /* Reboot persistence: a previous run left /SPLINK.TXT ->
     * SPIN.TXT and /SPREN.TXT behind. */
    if (argc > 1 && strcmp(argv[1], "verify") == 0) {
        char buf[128];
        ssize_t n = readlink("/SPLINK.TXT", buf, sizeof buf - 1);
        if (n > 0)
            buf[n] = 0;
        int ok = n > 0 && strcmp(buf, "SPIN.TXT") == 0
              && content_is("/SPLINK.TXT", "a b\nc\n")
              && content_is("/SPREN.TXT", "renamed-data");
        printf("spawn verify: %s (link -> %s)\n", ok ? "PASS" : "FAIL",
               n > 0 ? buf : "?");
        return ok ? 0 : 1;
    }

    printf("spawn: posix_spawn/rename/symlink demo\n");
    cleanup();
    write_file("/SPIN.TXT", "a b\nc\n");

    /* ---- posix_spawn with file actions ---- */
    {
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 0, "/SPIN.TXT", O_RDONLY, 0);
        posix_spawn_file_actions_addopen(&fa, 1, "/SPOUT.TXT",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char *const av[] = { "wc", NULL };
        pid_t pid = -1;
        int rc = posix_spawn(&pid, "/WC.ELF", &fa, NULL, av, environ);
        posix_spawn_file_actions_destroy(&fa);
        int status = 0;
        int waited = rc == 0 && waitpid(pid, &status, 0) == pid;
        CHECK(rc == 0 && waited && WIFEXITED(status) && WEXITSTATUS(status) == 0
              && content_is("/SPOUT.TXT", "2 3 6\n"),
              "posix_spawn wc with stdin/stdout file actions (rc=%d)", rc);
    }
    /* ---- posix_spawnp PATH search ---- */
    {
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, "/SPOUT2.TXT",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char *const av[] = { "WC.ELF", "/SPIN.TXT", NULL };
        char *const ev[] = { "PATH=/", NULL };
        pid_t pid = -1;
        int rc = posix_spawnp(&pid, "WC.ELF", &fa, NULL, av, ev);
        posix_spawn_file_actions_destroy(&fa);
        int status = 0;
        int waited = rc == 0 && waitpid(pid, &status, 0) == pid;
        CHECK(rc == 0 && waited && WEXITSTATUS(status) == 0
              && content_is("/SPOUT2.TXT", "2 3 6 /SPIN.TXT\n"),
              "posix_spawnp finds WC.ELF via PATH=/ (rc=%d)", rc);
    }
    /* ---- spawn missing program ---- */
    {
        char *const av[] = { "nope", NULL };
        pid_t pid = -1;
        int rc = posix_spawn(&pid, "/NOSUCH.ELF", NULL, NULL, av, environ);
        CHECK(rc == ENOENT, "posix_spawn missing program -> ENOENT (rc=%d)", rc);
    }
    /* ---- spawn envp + addchdir + attrs ---- */
    {
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addchdir_np(&fa, "/BIN");
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        sigset_t empty;
        sigemptyset(&empty);
        posix_spawnattr_setsigmask(&attr, &empty);
        posix_spawnattr_setsigdefault(&attr, &empty);
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID
                                      | POSIX_SPAWN_SETSIGMASK
                                      | POSIX_SPAWN_SETSIGDEF);
        char *const av[] = { "spawn", "child", NULL };
        char *const ev[] = { "SPTEST=spawn42", "PATH=/", NULL };
        pid_t pid = -1;
        int rc = posix_spawn(&pid, "/SPAWN.ELF", &fa, &attr, av, ev);
        posix_spawn_file_actions_destroy(&fa);
        posix_spawnattr_destroy(&attr);
        int status = 0;
        int waited = rc == 0 && waitpid(pid, &status, 0) == pid;
        CHECK(rc == 0 && waited && WEXITSTATUS(status) == 42
              && content_is("/BIN/SPCHILD.TXT", "ok"),
              "posix_spawn envp + addchdir + SETSID/SETSIG* attrs (rc=%d)", rc);
    }

    /* ---- rename ---- */
    write_file("/SPA.TXT", "alpha");
    CHECK(rename("/SPA.TXT", "/SPB.TXT") == 0
          && access("/SPA.TXT", F_OK) != 0
          && content_is("/SPB.TXT", "alpha"),
          "rename same directory");
    write_file("/SPC.TXT", "gamma-longer");
    CHECK(rename("/SPC.TXT", "/SPB.TXT") == 0
          && content_is("/SPB.TXT", "gamma-longer"),
          "rename overwrites existing file");
    CHECK(rename("/SPB.TXT", "/BIN/SPC.TXT") == 0
          && content_is("/BIN/SPC.TXT", "gamma-longer")
          && rename("/BIN/SPC.TXT", "/SPB.TXT") == 0,
          "rename across directories (and back)");
    mkdir("/SPDIR", 0755);
    write_file("/SPDIR/SPF.TXT", "inside");
    CHECK(rename("/SPDIR", "/SPDIR2") == 0
          && content_is("/SPDIR2/SPF.TXT", "inside"),
          "rename directory with contents");
    errno = 0;
    CHECK(rename("/NOSUCH.TXT", "/SPX.TXT") != 0 && errno == ENOENT,
          "rename missing source -> ENOENT");
    errno = 0;
    CHECK(rename("/SPB.TXT", "/SPDIR2") != 0 && errno == EISDIR,
          "rename file onto directory -> EISDIR");
    errno = 0;
    CHECK(rename("/SPDIR2", "/SPB.TXT") != 0 && errno == ENOTDIR,
          "rename directory onto file -> ENOTDIR");
    errno = 0;
    long r = syscall(SYS_renameat2, AT_FDCWD, "/SPB.TXT",
                     AT_FDCWD, "/SPIN.TXT", 1 /* RENAME_NOREPLACE */);
    CHECK(r != 0 && errno == EEXIST,
          "renameat2 RENAME_NOREPLACE onto existing -> EEXIST");
    r = syscall(SYS_renameat2, AT_FDCWD, "/SPB.TXT",
                AT_FDCWD, "/SPREN.TXT", 1);
    /* SPREN.TXT now holds gamma-longer; rewrite for verify mode. */
    write_file("/SPREN.TXT", "renamed-data");
    CHECK(r == 0 && content_is("/SPREN.TXT", "renamed-data"),
          "renameat2 RENAME_NOREPLACE to free name");
    {
        /* Open file renamed in the same directory: the fd keeps
         * working (in-place slot rename). */
        write_file("/SPOLD.TXT", "before");
        int fd = open("/SPOLD.TXT", O_RDWR);
        int ok = fd >= 0 && rename("/SPOLD.TXT", "/SPA.TXT") == 0
              && pwrite(fd, "after!", 6, 0) == 6;
        if (fd >= 0)
            close(fd);
        CHECK(ok && content_is("/SPA.TXT", "after!"),
              "rename open file (same dir), fd still writes");
    }

    /* ---- symlinks ---- */
    CHECK(symlink("SPIN.TXT", "/SPLINK.TXT") == 0
          && content_is("/SPLINK.TXT", "a b\nc\n"),
          "symlink relative target, read through link");
    {
        struct stat lst, st;
        int ok = lstat("/SPLINK.TXT", &lst) == 0 && S_ISLNK(lst.st_mode)
              && lst.st_size == 8
              && stat("/SPLINK.TXT", &st) == 0 && S_ISREG(st.st_mode)
              && st.st_size == 6;
        CHECK(ok, "lstat is link (size=target len), stat follows");
    }
    {
        char buf[128];
        ssize_t n = readlink("/SPLINK.TXT", buf, sizeof buf - 1);
        if (n > 0)
            buf[n] = 0;
        errno = 0;
        int bad = readlink("/SPIN.TXT", buf, sizeof buf);
        CHECK(n == 8 && strcmp(buf, "SPIN.TXT") == 0
              && bad < 0 && errno == EINVAL,
              "readlink exact target; regular file -> EINVAL");
    }
    CHECK(symlink("../SPIN.TXT", "/BIN/SPREL.TXT") == 0
          && content_is("/BIN/SPREL.TXT", "a b\nc\n"),
          "relative symlink with .. from subdirectory");
    CHECK(symlink("/BIN", "/SPDIRLNK") == 0
          && content_is("/SPDIRLNK/SPREL.TXT", "a b\nc\n"),
          "symlink to directory, path through link");
    {
        /* Dangling link: lstat ok, stat/open ENOENT, O_CREAT
         * creates the target. */
        symlink("SPDNEW.TXT", "/SPDANG.TXT");
        struct stat lst, st;
        errno = 0;
        int stat_rc = stat("/SPDANG.TXT", &st);
        int stat_errno = errno;
        int fd = open("/SPDANG.TXT", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        int wrote = fd >= 0 && write(fd, "made", 4) == 4;
        if (fd >= 0)
            close(fd);
        CHECK(lstat("/SPDANG.TXT", &lst) == 0 && S_ISLNK(lst.st_mode)
              && stat_rc != 0 && stat_errno == ENOENT
              && wrote && content_is("/SPDNEW.TXT", "made")
              && content_is("/SPDANG.TXT", "made"),
              "dangling link: lstat ok, stat ENOENT, O_CREAT makes target");
    }
    {
        symlink("SPLOOP2.TXT", "/SPLOOP1.TXT");
        symlink("SPLOOP1.TXT", "/SPLOOP2.TXT");
        errno = 0;
        int fd = open("/SPLOOP1.TXT", O_RDONLY);
        int e = errno;
        struct stat lst;
        CHECK(fd < 0 && e == ELOOP
              && lstat("/SPLOOP1.TXT", &lst) == 0 && S_ISLNK(lst.st_mode),
              "symlink loop -> ELOOP, lstat still works");
    }
    errno = 0;
    {
        int fd = open("/SPLINK.TXT", O_RDONLY | O_NOFOLLOW);
        CHECK(fd < 0 && errno == ELOOP, "open O_NOFOLLOW on link -> ELOOP");
    }
    errno = 0;
    {
        int fd = open("/SPLINK.TXT", O_WRONLY | O_CREAT | O_EXCL, 0644);
        CHECK(fd < 0 && errno == EEXIST,
              "open O_CREAT|O_EXCL on link -> EEXIST");
    }
    errno = 0;
    CHECK(symlink("SPIN.TXT", "/SPLINK.TXT") != 0 && errno == EEXIST,
          "symlink onto existing name -> EEXIST");
    {
        /* symlinkat/readlinkat through a dirfd. */
        int dfd = open("/BIN", O_RDONLY);
        char buf[128];
        ssize_t n = -1;
        int ok = dfd >= 0
              && symlinkat("../SPIN.TXT", dfd, "SPLINK2.TXT") == 0;
        if (ok) {
            n = readlinkat(dfd, "SPLINK2.TXT", buf, sizeof buf - 1);
            if (n > 0)
                buf[n] = 0;
        }
        if (dfd >= 0)
            close(dfd);
        unlink("/BIN/SPLINK2.TXT");
        CHECK(ok && n == 11 && strcmp(buf, "../SPIN.TXT") == 0,
              "symlinkat/readlinkat via dirfd");
    }
    CHECK(rename("/SPLINK.TXT", "/SPLINK2.TXT") == 0
          && content_is("/SPLINK2.TXT", "a b\nc\n")
          && rename("/SPLINK2.TXT", "/SPLINK.TXT") == 0,
          "rename moves the link itself");
    {
        /* Rename onto a symlink replaces the link, not target. */
        write_file("/SPC.TXT", "replacer");
        int ok = rename("/SPC.TXT", "/SPDANG.TXT") == 0
              && content_is("/SPDANG.TXT", "replacer")
              && content_is("/SPDNEW.TXT", "made");
        struct stat lst;
        ok = ok && lstat("/SPDANG.TXT", &lst) == 0 && S_ISREG(lst.st_mode);
        CHECK(ok, "rename onto symlink replaces link, target untouched");
    }
    CHECK(unlink("/SPDIRLNK") == 0 && access("/BIN/SPREL.TXT", F_OK) == 0,
          "unlink link leaves target");
    errno = 0;
    CHECK(link("/SPIN.TXT", "/SPHARD.TXT") != 0 && errno == EPERM,
          "hard link -> EPERM (FAT has no link count)");

    printf("spawn: %s %d/%d\n", passed == checks ? "PASS" : "FAIL",
           passed, checks);
    /* Leave /SPLINK.TXT and /SPREN.TXT for `spawn verify`
     * after a reboot; clean the rest. */
    unlink("/SPOUT.TXT");
    unlink("/SPOUT2.TXT");
    unlink("/SPA.TXT");
    unlink("/SPB.TXT");
    unlink("/SPDANG.TXT");
    unlink("/SPDNEW.TXT");
    unlink("/SPLOOP1.TXT");
    unlink("/SPLOOP2.TXT");
    unlink("/BIN/SPREL.TXT");
    unlink("/BIN/SPCHILD.TXT");
    unlink("/SPDIR2/SPF.TXT");
    rmdir("/SPDIR2");
    return passed == checks ? 0 : 1;
}
