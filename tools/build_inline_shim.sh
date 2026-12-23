#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-intel64}" != intel64 ]]; then
    printf 'The reference inline fixture has been validated for intel64 only\n' >&2
    exit 2
fi
compiler="${MINGW_CC:-x86_64-w64-mingw32-gcc}"
python="${MENDER_PYTHON:-python3}"
mkdir -p build/intel64
"$compiler" -O0 -DSHIM_HOST -DINLINE_HOOK_HOST -nostdlib \
    -Wl,-e,mainCRTStartup -Wl,--subsystem,console -Wl,--dynamicbase,--nxcompat \
    -o build/intel64/division-inline-demo.exe tests/incident_fixture.c -lkernel32
"$python" -m tests.build_inline_fixture \
    --target-exe build/intel64/division-inline-demo.exe \
    --output build/intel64/mender-division-inline.dll --compiler "$compiler"
printf '%s\n' build/intel64/division-inline-demo.exe build/intel64/mender-division-inline.dll
