# Deployment readiness plan

Mender can collect a Windows crash, accept an agent's diagnosis and replacement C,
compile a DLL, validate it, publish a signed repair, and install its inline hook at
the next application launch. The native debugger detaches before the executable's
entry point continues. The application needs no shim loader of its own.

The [deployment status](host-deployment-review.md) describes the limits of each
component. The [host workflow](host-workflow.md) explains configuration and operation.

## Implemented and tested

- WER LocalDumps collection, offline evidence queues, HTTPS upload, host credentials,
  dependency snapshots, storage limits, and vendor report export.
- Bounded MCP access to incidents, decompiler evidence, candidate source, build
  receipts, validation results, and publication history.
- Replacement C compiled with an explicit function signature and calling convention.
  The native installer checks the target's file hash and loaded entry bytes.
- A Windows compiler worker with resource limits, separate validation contracts,
  repeated failing-input and regression tests, and an explicit complexity gate.
- Signed manifests, startup installation and debugger detach, activation receipts,
  a bounded offline patch cache, and rollback on subsequent launches.
- Host packaging, installation, upgrade rollback, and restoration of WER settings
  and scheduled-task enrollment on uninstall.
- A long-running process mode with an independent readiness probe and exit monitoring.
- Investigation without a supplied repair contract: bounded dump-memory reads,
  evidence-linked target/signature proposals, and optional experimental Windows
  compilation. See [the investigation workflow](unknown-binary-investigation.md).

The [crash corpus](windows-crash-corpus.md) covers 14 Windows bug classes on both
x64 and x86. Its applications contain bugs and triggering inputs, without repair
code. The [repair evaluation](repair-evaluation.md) describes replacements authored
and compiled after observing the failures. These tests establish behavior for
known interfaces and specified inputs. The newer investigation stage attempts ABI
inference, but does not prove it correct or restore the memory of a process that
has already terminated.

## Before deployment to a product

- Define that application's intended behavior, calling conventions, health checks,
  representative workloads, startup integration, update rules, and state recovery.
- Test real product binaries, stress and long-running workloads, interrupted updates,
  repeated failures, rollback, and signed release artifacts on clean Windows hosts.
- Integrate service-manager startup where needed. The current lifecycle supervisor
  does not register or manage Windows services through the Service Control Manager.
- Establish evidence consent and redaction, credential and certificate management,
  monitoring, backups, and staged release. Dumps and binaries can contain private data.
- Provide controller availability, request rate limits, and enterprise package
  distribution appropriate to the intended fleet.

A successful repair trial supports its observed cases and configured regressions.
Broader deployment still depends on the application's own acceptance coverage.
