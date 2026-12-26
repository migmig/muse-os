/* libfoo.so: proves DT_NEEDED resolution, copy/global data,
 * library constructors and TLS in a shared library. */
#include "foo.h"

int foo_counter;

static __thread int foo_tls;

__attribute__((constructor))
static void foo_init(void)
{
    foo_counter = 41;
}

int foo_add(int a, int b)
{
    return a + b;
}

int foo_mul(int a, int b)
{
    return a * b;
}

int foo_bump(void)
{
    return ++foo_counter;
}

const char *foo_version(void)
{
    return "libfoo 1.0";
}

void foo_tls_set(int v)
{
    foo_tls = v;
}

int foo_tls_get(void)
{
    return foo_tls;
}
