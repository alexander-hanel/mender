# Capture a crash, then let WER finish

Mender can register a native executable as Windows' AeDebug postmortem debugger.
When an enrolled application crashes, it captures the original exception and a
full-memory dump, detaches, and exits without signaling the event supplied by WER.
Windows can then finish its normal error reporting. Analysis and repair generation
run through the existing collector and controller after capture.

This implementation does not repair or resume the failed operation. Startup repair
remains the place where a validated replacement is installed. JIT-generated and
unpacked application code remain outside the project scope. `JIT_DEBUG_INFO` here
is the name of Windows' postmortem exception metadata, unrelated to generated code.

```mermaid
sequenceDiagram
    participant App as Application
    participant WER as Windows Error Reporting
    participant Capture as Mender postmortem
    participant Collector as Host collector
    participant Agent as Controller and AI agent
    App->>WER: Unhandled exception
    WER->>Capture: PID, inherited event, original exception metadata
    Capture->>App: Attach and inspect original fault context
    Capture->>Capture: Write bounded dump and receipt
    Capture->>App: Detach
    Capture-->>WER: Exit with WER event unsignaled
    WER->>WER: Continue reporting and configured collection
    Collector->>Agent: Queue and upload crash evidence
    Agent->>Agent: Diagnose, compile, and validate a startup repair
```

## Installation

Build with `tools/provision_windows_builder.ps1`. Both x64 and x86 capture
executables are produced. CMake builds `mender-postmortem` for the chosen target;
use separate x64 and Win32 build directories when preparing a package manually.

```powershell
.\host\package.ps1 -Runner .\build\mender-runner.exe `
  -StartupLauncher .\build\mender-startup.exe `
  -PostmortemX64 .\build\mender-postmortem.exe `
  -PostmortemX86 .\build\mender-postmortem-ia32.exe `
  -Output .\mender-host.zip
Expand-Archive .\mender-host.zip C:\Deploy\Mender
& C:\Deploy\Mender\install.ps1 -Config C:\Deploy\host.json `
  -Destination C:\ProgramData\Mender -EnablePostmortem
```

The host configuration still supplies `samples`, their exact executable paths and
dump directories, writer identities, and `max_dump_mb`. Signing requirements apply
to the new scripts and native binaries too. Installing directly from the checkout
can instead supply `-PostmortemX64` and `-PostmortemX86` to `install.ps1`.

AeDebug registration is machine-wide, with separate x64 and x86 registry views.
The installer refuses to replace an existing debugger. Windows will also start
Mender for unenrolled crashes; Mender checks the executable's full path and exits
without attaching to those applications. This does not register a WER runtime
exception module inside the target, so application cooperation is unnecessary.

The installed `postmortem` directory contains the executable pair, a small
`capture.ini`, and the original registry values. Ordinary application users have
read/execute access there; only administrators and SYSTEM can modify it. Controller
tokens remain in the separately protected host configuration. The application
identity must have write access to its configured dump directory.

`-Uninstall` restores the original `Debugger` and `Auto` values and their types.
If another debugger changed them after installation, uninstall stops before
overwriting that registration and leaves its backup available. `-Upgrade` updates
the capture executables with the rest of the package. Enabling capture on an
existing installation requires uninstalling and reinstalling with the switch;
incident data is retained unless `-PurgeData` is selected.

## Capture and handoff

The native entry point receives `capture.ini`, `%ld` for the PID, `%ld` for WER's
inherited event, and `0x%p` for the remote `JIT_DEBUG_INFO` address. It checks the
metadata's architecture and reads the saved exception record and CPU context.
`MiniDumpWriteDump` receives those local copies with `ClientPointers = FALSE`.
The debugger's attach breakpoint is not used as the crash location.

After attaching, Mender disables killing the target on debugger exit. It holds
the initial attach breakpoint while capturing, continues that debugger event,
and detaches. The original exception is never declared handled, and WER's event
is never signaled. A capture failure follows the same handoff path. A watchdog
bounds the attached work to the configured timeout plus two seconds; the default
capture timeout is 30 seconds. The AI agent never runs on that critical path.

Dumps are first written with a `.partial` extension. DbgHelp's output callback
enforces the byte limit while writing. Only a completed dump becomes `.dmp`.
The adjacent `.capture.json` records capture errors, the original exception,
attachment/detachment, and elapsed milliseconds. A hard timeout can leave a
`started` receipt and an unpublished partial file; the collector ignores those.

Windows can invoke the postmortem debugger more than once for a failure. Mender
uses PID plus process creation time and a file lock to avoid duplicate captures.
If both Mender and LocalDumps produce a dump, the collector uses process lifetime
and original exception metadata to group them into one incident, preferring the
Mender dump when both are available. Missing identity fields fall back to the
existing dump-hash identity rather than guessing. Original dump files stay in the
application's dump directory; the existing queue quota does not impose a total
disk quota on that directory.

Microsoft documents the unsignaled-event handoff in
[Enabling Postmortem Debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/enabling-postmortem-debugging).
Its [LocalDumps documentation](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps)
separately warns that automatic debugging suppresses local dump collection.
Our Windows VM produced a LocalDumps file after this handoff. That observation
does not guarantee identical behavior on every Windows version or WER policy;
Mender's own dump provides evidence independently of that fallback.

## Implementation and verification

- `host/postmortem.cpp`: native capture, original exception handling, bounded I/O,
  duplicate suppression, detach, and unsignaled-event exit.
- `host/postmortem.ps1`: registry registration, ownership checks, and restoration.
- `host/install.ps1` and `host/package.ps1`: deployment integration.
- `host/agent.ps1` and `host/evidence.ps1`: incident queue and duplicate grouping.
- `tests/postmortem_fixture.cpp`: a real access violation and controlled handoff.
- `tests/windows_postmortem.py`: timed x64/x86 tests, actual WER crashes, package
  installation, collector integration, upgrade, and registry restoration.

Run the suite as administrator in a checkpointed Windows VM:

```powershell
python .\tests\windows_postmortem.py --config .\worker.json --output .\postmortem-results
```

Use a fresh output directory. The suite restores its registry changes in cleanup;
restore the VM checkpoint after collecting results as well. It expects no existing
`MenderCollector` task and no existing AeDebug debugger. Actual WER tests require
WER reporting to be enabled and record Event 1001 as evidence of the handoff.
