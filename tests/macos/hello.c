/* hello: milestone (c), a C program built against Darling's SDK and libSystem, run by dyld. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char *p = malloc(64);
    strcpy(p, "hello from macOS libSystem");
    printf("%s (argc=%d, pid=%d)\n", p, argc, (int)getpid());
    free(p);
    return 0;
}
