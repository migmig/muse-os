/* dynbar: dynamically linked against libbar.so, which lives in
 * /ALT, outside ld-musl's default search path. With the default
 * environment ld-musl refuses to start it gracefully (exit
 * 127); with LD_LIBRARY_PATH=/alt it runs (0.16.0). */
#include <stdio.h>

int bar_answer(void);

int main(void)
{
    printf("dynbar: bar_answer() = %d\n",
           bar_answer());
    return 0;
}
