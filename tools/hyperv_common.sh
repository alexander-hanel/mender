#!/usr/bin/env bash
# Source from the transport and optional integration scripts.
mender_project=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
mender_lab() {
    "${MENDER_TEST_PYTHON:-python3}" "$mender_project/tools/hyperv_transport.py" "$@"
}
mender_lab check
