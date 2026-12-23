// Agent-supplied repair body for the division fixture. The common runtime
// verifies the target build and entry, then installs the inline trampoline.
#include <windows.h>

static volatile int *active_divisor;

int MenderPatchPrepare(void) {
    HMODULE module = GetModuleHandleA(MENDER_TARGET_MODULE);
    if (!module) return 0;
    active_divisor = (volatile int *)GetProcAddress(module, "divisor");
    return active_divisor != 0;
}

int MENDER_TARGET_CALL MenderRepair(int value) {
    if (*active_divisor == 0) return 0;
    return MenderOriginal(value);
}
