#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compiler="${MINGW_CXX:-x86_64-w64-mingw32-g++}"
mkdir -p build
"$compiler" -std=c++17 -O2 -static -municode -Wl,--dynamicbase,--nxcompat \
    host/runner.cpp -o build/mender-runner.exe
"$compiler" -std=c++17 -O2 -static -municode -Wl,--dynamicbase,--nxcompat \
    host/startup.cpp -o build/mender-startup.exe -lbcrypt
printf '%s\n' build/mender-runner.exe build/mender-startup.exe

"$compiler" -std=c++17 -O2 -static -municode -Wl,--dynamicbase,--nxcompat \
    host/postmortem.cpp -o build/mender-postmortem.exe -ldbghelp
"${MINGW_CXX_X86:-i686-w64-mingw32-g++}" -std=c++17 -O2 -static -municode -Wl,--dynamicbase,--nxcompat \
    host/postmortem.cpp -o build/mender-postmortem-ia32.exe -ldbghelp
printf '%s\n' build/mender-postmortem.exe build/mender-postmortem-ia32.exe
