# Real Windows Workstation Service evaluation

WKST-P1-01 reproduced against the actual `LanmanWorkstation` service on
the dedicated VM, using `wkssvc.dll` version `10.0.26100.8521`. Two page-heap runs
produced matching access violations. The source report's larger ordinary-heap
crash did not reproduce in two attempts on this VM.

After real Zword MCP inspection and crash reproduction, a bounds-check shim was
written, compiled by the Windows worker, attached to the running service and
tested after debugger detach. All 24 RPC tests passed: eight valid inputs and
sixteen internally rejected malformed inputs. This extends evaluation to a
real Windows system DLL and service, with its ABI checked against instructions.

The [technical walkthrough](runtime-repair-technical-report.md) contains the reverse
engineering, complete C replacement, trampoline explanation, and results. The
original binaries, dumps, and timed evidence remain in a separate local archive;
they are not shipped with this source distribution.

The existing RPC wrapper still discards decoder errors, and original-trampoline
exception unwinding remains a release deferral. Other RPC operations and a
Microsoft-patched build were not tested. No patch was published. The VM was
restored to its original vulnerable checkpoint and powered off; other lab VMs
continued running.
