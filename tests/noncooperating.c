// Ordinary console application: no Mender imports, environment lookup or loader.
#include <stdio.h>
#include <stdlib.h>
__declspec(noinline) __declspec(dllexport) int quotient(int value, int divisor) {
    return value / divisor;
}
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    printf("%d\n", quotient(atoi(argv[1]), atoi(argv[2])));
    return 0;
}
