/* dynfoo: dynamically linked against libfoo.so (DT_NEEDED
 * libfoo.so + libc.so). ld-musl must find libfoo.so in /lib,
 * run its constructor, resolve PLT calls and the copy/global
 * data, and set up the library's TLS. */
#include <stdio.h>
#include <string.h>
#include "foo.h"

static int checks, passed;

#define CHECK(cond, name) do { \
    checks++; \
    if (cond) { passed++; printf("ok %d - %s\n", checks, name); } \
    else printf("FAIL %d - %s\n", checks, name); \
} while (0)

int main(void)
{
    printf("dynfoo: %s, foo_counter=%d\n", foo_version(), foo_counter);

    CHECK(strcmp(foo_version(), "libfoo 1.0") == 0, "foo_version()");
    CHECK(foo_add(20, 22) == 42, "foo_add(20,22) == 42 (PLT call)");
    CHECK(foo_counter == 41, "constructor set foo_counter = 41");
    CHECK(foo_bump() == 42, "foo_bump() == 42");
    CHECK(foo_counter == 42, "global write visible in main program");
    foo_counter = 100;
    CHECK(foo_bump() == 101, "main writes, library sees it");

    foo_tls_set(777);
    CHECK(foo_tls_get() == 777, "TLS inside shared library");

    printf("dynfoo: %s %d/%d checks passed\n",
           passed == checks ? "PASS" : "FAIL", passed, checks);
    return passed == checks ? 0 : 1;
}
