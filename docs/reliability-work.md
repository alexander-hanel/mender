# Reliability and validation

The [deployment status](host-deployment-review.md) records the remaining boundaries.
The architecture is described in [inline repairs](inline-patch-design.md) and the
[host workflow](host-workflow.md).

## Current checks

The controller unit suite covers incident identity, dependency upload and storage
limits, bounded MCP operations, ABI contracts, generated replacement compilation,
model/dispatcher behavior, publication policy, host credentials, TLS, signed
manifests, and Windows compiler request/result binding. Run it with:

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
```

The Windows integrations exercise distinct parts of the deployment:

| Script | What it checks |
| --- | --- |
| `tests/run_startup_hyperv.sh` | Unchanged executable, generated repair, debugger detach, wrong-build rejection, and rejection of incorrect replacement behavior. |
| `tests/run_host_hyperv.sh` | Real WER dump, large-dump collection, offline queue, HTTPS, install/upgrade, independent validation, signed publication, startup/offline launches, export, and uninstall. |
| `tests/run_service_hyperv.sh` | Independent readiness, continued execution after detach, and process exit monitoring. |
| `tests/run_windows_build_hyperv.sh` | Native MSVC compilation, job limits, descendant termination, diagnostics, and workspace cleanup. |
| `tests/run_crash_corpus_hyperv.sh` | Original crashes/hangs and valid-input controls across 14 classes on x64 and x86. |
| `tests/windows_binary_review.py` | Actual x64/WOW64 minidumps, capture truncation and stale markers, Unicode executable/DLL names, TLS breakpoints, duplicate DLL basenames, and x86 calling conventions. Run inside the validation VM after provisioning this checkout's Windows worker. |

These scripts require the dedicated [lab configuration](lab-vm.md). They retain
results separately from source. A skipped compiler test or unavailable VM is not
a successful execution of that part of the suite.

## Mender 0.2 regression, 22 December 2026

The renamed controller and native interfaces passed the following checks:

- 29 Python tests, with the real MinGW compilation check enabled.
- A wheel installed into a fresh environment: all six commands, both MCP entry
  points, real incident operations, and the packaged MinHook support sources.
- CMake cross-compilation and native MSVC builds of the runners and startup
  launchers. Loaded-entry identity checks passed on Windows x64 and x86.
- 180 baseline processes across the 14-class Windows corpus, followed by 28 rebuilt
  repair DLLs, 270 acceptance processes, and 28 supplemental behavior probes.
- Host installation and upgrade, real WER collection, large-dump and identity
  checks, HTTPS and offline upload, incorrect-repair rejection, signed publication,
  four startup launches including an offline launch, runner limits, export, and
  uninstall.
- PowerShell and shell syntax, local documentation links, and desktop/mobile
  rendering of the self-contained article, including all 15 source listings.

The repair regression reused previously evaluated replacement logic and rebuilt
it against newly observed binaries with the current interfaces. It tests the
implementation after the naming changes; it is not another autonomous diagnosis
benchmark. Raw artifacts and the two corrected test-harness failures are retained
outside the source checkout.

## Earlier evaluations

A model trial generated replacement C from Zword evidence and public requirements,
compiled it on Windows, passed independent acceptance, and published the division
repair. The application source and private acceptance cases were withheld from
the model. This tested the division reference, not arbitrary unknown programs.

The [28-target corpus evaluation](repair-evaluation.md) used real Zword MCP analysis,
replacement C authored during the run, native Windows compilation, startup hooks,
and debugger detach. It completed 270 acceptance process executions and 10,600
supplemental function calls. Fixture source and explicit ABI contracts were
available; this was not a blinded benchmark. Execution exposed and corrected MSVC
export linkage and x86 ASLR entry comparison. Negative native checks reject changed
entry bytes and malformed relocation metadata.

The [Workstation Service evaluation](wkst-repair-evaluation.md) reproduced a real
service over-read under page heap, then tested a generated repair through 24 RPC
requests after debugger detach. The wrapper's discarded error status and the
original trampoline's unwind behavior remain unresolved. That candidate was not
published or sent to a vendor.

Historical binaries, logs, dumps, and original source snapshots are retained in a
separate local archive. They are not included in this source distribution. Historical
DLL hashes do not identify newly compiled DLLs after interface-name changes.
