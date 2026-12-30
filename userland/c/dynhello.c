/* dynhello: dynamically linked musl program (PT_INTERP =
 * /lib/ld-musl-x86_64.so.1, DT_NEEDED libc.so only). Exercises
 * printf/malloc through the shared libc, dlopen/dlsym of
 * libfoo.so, a failing dlopen, and file-backed mmap. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

static int checks, passed;

#define CHECK(cond, name) do { \
    checks++; \
    if (cond) { passed++; printf("ok %d - %s\n", checks, name); } \
    else printf("FAIL %d - %s\n", checks, name); \
} while (0)

int main(int argc, char **argv)
{
    printf("dynhello: dynamic musl program, argc=%d argv0=%s\n",
           argc, argc > 0 ? argv[0] : "(none)");

    char *buf = malloc(4096);
    CHECK(buf != NULL, "malloc via shared libc");
    if (buf) {
        strcpy(buf, "hello from ld-musl");
        CHECK(strcmp(buf, "hello from ld-musl") == 0, "malloc memory usable");
        free(buf);
    }

    const char *lp = getenv("LD_LIBRARY_PATH");
    printf("dynhello: LD_LIBRARY_PATH=%s\n", lp ? lp : "(null)");
    CHECK(lp && strcmp(lp, "/lib") == 0, "LD_LIBRARY_PATH env");

    /* dlopen a library that is not linked in. */
    void *h = dlopen("libfoo.so", RTLD_NOW | RTLD_LOCAL);
    CHECK(h != NULL, "dlopen libfoo.so");
    if (h) {
        int (*mul)(int, int) = (int (*)(int, int))dlsym(h, "foo_mul");
        CHECK(mul != NULL, "dlsym foo_mul");
        if (mul)
            CHECK(mul(6, 7) == 42, "foo_mul(6,7) == 42 via dlsym");
        int *counter = (int *)dlsym(h, "foo_counter");
        CHECK(counter != NULL && *counter == 41,
              "libfoo constructor ran (foo_counter == 41)");
        CHECK(dlclose(h) == 0, "dlclose libfoo.so");
    } else {
        printf("dynhello: dlerror: %s\n", dlerror());
    }

    /* Failing dlopen must report, not crash. */
    void *bad = dlopen("libnope.so", RTLD_NOW);
    CHECK(bad == NULL, "dlopen libnope.so fails");
    const char *err = dlerror();
    printf("dynhello: dlerror: %s\n", err ? err : "(null)");
    CHECK(err != NULL, "dlerror reports missing library");

    /* File-backed mmap (demand-paged through the page cache). */
    int fd = open("/README.TXT", O_RDONLY);
    CHECK(fd >= 0, "open /README.TXT");
    if (fd >= 0) {
        struct stat st;
        CHECK(fstat(fd, &st) == 0 && st.st_size > 100, "fstat size");
        char *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        CHECK(p != MAP_FAILED, "mmap file MAP_PRIVATE");
        if (p != MAP_FAILED) {
            CHECK(memcmp(p, "MuseOS data disk", 16) == 0,
                  "file mmap contents match");
            CHECK(munmap(p, 4096) == 0, "munmap file mapping");
        }
        /* MAP_SHARED file mappings work since 0.19.0. */
        char *s = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
        CHECK(s != MAP_FAILED && memcmp(s, "MuseOS data disk", 16) == 0,
              "mmap file MAP_SHARED reads through page cache");
        if (s != MAP_FAILED)
            munmap(s, 4096);
        close(fd);
    }

    printf("dynhello: %s %d/%d checks passed\n",
           passed == checks ? "PASS" : "FAIL", passed, checks);
    return passed == checks ? 0 : 1;
}
