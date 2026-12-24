/* wc.c — a small coreutils-style wc in C (musl), MuseOS 0.11.0.
 *
 * Usage: wc [file]   (stdin when no file is given)
 * Prints "lines words bytes" (+ filename). Works in shell
 * pipelines, e.g. `seq 20 | wc`.
 */
#include <stdio.h>
#include <ctype.h>

int main(int argc, char **argv)
{
    FILE *in = stdin;
    const char *name = NULL;
    if (argc > 1) {
        name = argv[1];
        in = fopen(name, "r");
        if (!in) {
            perror(name);
            return 1;
        }
    }
    long lines = 0, words = 0, bytes = 0;
    int in_word = 0, c;
    while ((c = fgetc(in)) != EOF) {
        bytes++;
        if (c == '\n')
            lines++;
        if (isspace(c)) {
            in_word = 0;
        } else if (!in_word) {
            in_word = 1;
            words++;
        }
    }
    if (name) {
        printf("%ld %ld %ld %s\n", lines, words, bytes, name);
        fclose(in);
    } else {
        printf("%ld %ld %ld\n", lines, words, bytes);
    }
    return 0;
}
