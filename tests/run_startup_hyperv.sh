#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-startup-test.XXXXXX")
remote=$(basename "$work")
cp tests/startup_hyperv.ps1 "$work/check.ps1"
zip -q "$work/input.zip" build/noncooperating.exe build/noncooperating-repair.dll build/mender-startup.exe build/mender-runner.exe build/noncooperating-contract.json build/noncooperating-bad.dll host/agent.ps1 host/acceptance.ps1 host/evidence.ps1 host/lifecycle.ps1 host/service-job.ps1
mender_lab submit "$work"
printf '%s\n' "Test evidence: $work"
