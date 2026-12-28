/* libbar.so is put on the disk image under /ALT only, outside
 * ld-musl's default search path: running dynbar with the
 * default environment fails inside ld-musl with a clean "Error
 * loading shared library" message (exit 127), while
 * LD_LIBRARY_PATH=/alt makes it run (0.16.0 paths demo). */
int bar_answer(void)
{
    return 42;
}
