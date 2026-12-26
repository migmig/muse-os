/* dynbar: dynamically linked against libbar.so, which is not on
 * the disk. ld-musl should refuse to start it gracefully. */
#include <stdio.h>

int bar_answer(void);

int main(void)
{
    printf("dynbar: bar_answer() = %d (should not get here)\n",
           bar_answer());
    return 0;
}
