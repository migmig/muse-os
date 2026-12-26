/* libfoo: tiny shared library for the dynamic-linking demos. */
#ifndef FOO_H
#define FOO_H

/* Initialised by a library constructor to 41. */
extern int foo_counter;

int foo_add(int a, int b);
int foo_mul(int a, int b);
/* Increments foo_counter and returns the new value. */
int foo_bump(void);
const char *foo_version(void);
/* Thread-local storage living in the shared library. */
void foo_tls_set(int v);
int foo_tls_get(void);

#endif
