#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-service-test.XXXXXX")
remote=$(basename "$work")
cp tests/service_lifecycle_hyperv.ps1 "$work/check.ps1"
zip -q "$work/input.zip" host/lifecycle.ps1 host/service-job.ps1 build/mender-runner.exe build/mender-startup.exe build/service-fixture.exe build/service-repair.dll
mender_lab submit "$work"
printf '%s\n' "Test evidence: $work"
