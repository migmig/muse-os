/* libbar.so is built only so dynbar can link against it; it is
 * deliberately NOT put on the disk image, so running dynbar must
 * fail inside ld-musl with a clean "Error loading shared library"
 * message (and exit 127), not a kernel fault. */
int bar_answer(void)
{
    return 42;
}
