// The division fixture defines a zero result for a zero divisor.
// Keep the application's original calculation for every other input.
typedef int (__cdecl *Calculate)(int);

__declspec(dllexport) int __cdecl MenderDivideV1(int value, int divisor, Calculate original) {
    if (divisor == 0) return 0;
    return original(value);
}
