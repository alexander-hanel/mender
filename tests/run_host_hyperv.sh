#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-host-test.XXXXXX")
remote=$(basename "$work")
cp tests/host_hyperv.ps1 "$work/check.ps1"
mkdir -p build/intel64
"${MENDER_MINGW_X64:-x86_64-w64-mingw32-gcc}" -O2 -o build/noncooperating.exe tests/noncooperating.c
"${MENDER_TEST_PYTHON:-python3}" -m tests.build_startup_fixture
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj "/CN=mender-test" -keyout "$work/signing.key" -out "$work/signing.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" -keyout "$work/tls.key" -out "$work/tls.crt" >/dev/null 2>&1
zip -q "$work/input.zip" controller/__init__.py controller/security.py controller/policy.py controller/server.py controller/division-patch.example.json host/agent.ps1 host/acceptance.ps1 host/evidence.ps1 host/lifecycle.ps1 host/service-job.ps1 host/launch.ps1 host/install.ps1 host/postmortem.ps1 host/package.ps1 host/host.example.json build/noncooperating.exe build/noncooperating-repair.dll build/noncooperating-bad.dll build/noncooperating-contract.json build/mender-startup.exe build/mender-runner.exe
zip -qr "$work/input.zip" build/noncooperating-work/incidents/division/candidates

(cd "$work" && zip -q input.zip signing.key signing.crt tls.key tls.crt)
mender_lab submit "$work"
mender_lab fetch "$work" launch-result.json "$work/"
mender_lab fetch "$work" incident-result.json "$work/"
printf '%s\n' "Test evidence: $work"
