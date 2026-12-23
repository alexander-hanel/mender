# What breaks when Mender meets a different binary

Review date: 22 December 2026.

The most important failures were assumptions hidden by the original fixtures.
The automatic driver always selected an x64 compiler. Successful decompilation of
a caller could satisfy the evidence requirement for an entirely different repair
target. The driver did not read the exception stream in the crash dump. These
were implementation defects, and they are now corrected.

Windows testing found two more problems that source inspection alone did not
settle. Unicode module names needed to come from `GetModuleFileNameW`, rather than
the Toolhelp snapshot's display name. And the advertised x86 `thiscall` declaration
did not compile as C with MSVC. Both now have working implementations and native
regression tests.

## Corrections

| Priority | Previous assumption and consequence | Change |
| --- | --- | --- |
| High | Every automatic candidate could use the default x64 build. An x86 incident failed before useful validation. | The driver passes the contract's architecture and supports the configured x86 compiler. |
| High | A C `__thiscall` declaration was sufficient. MSVC rejected the generated header and body. | A generated native adapter receives `this` in ECX, reserves EDX, and forwards stack arguments to the C body. |
| High | Every x86 replacement had a cdecl export name. `stdcall` and `fastcall` use different decoration. | The Windows linker receives the correct export alias, including the `thiscall` adapter. |
| High | A basename uniquely identified a loaded DLL. Another module with the same name could be selected. | The runtime checks every matching candidate's file hash, holds a reference to the selected module, and rejects two matching instances as ambiguous. |
| High | A file name was a short ASCII identifier. Ordinary applications with spaces or Unicode names failed validation or target selection. | ABI validation accepts Windows basenames with spaces and Unicode. Native lookup uses Unicode loader paths; generated headers escape Unicode and Windows compilation uses UTF-8. |
| High | Any successful decompilation established enough evidence to submit a repair. | The bridge requires the exact target module and resolved function address. A wrong module basename is rejected before calling the model. |
| High | Bounded console output was complete output. A validation could reason about a silently shortened capture. | The runner records byte counts and truncation. The host and controller require complete capture for every observation. |
| Medium | Reusing a runner path was harmless. A previous timeout marker could make a later normal exit look like another timeout. | The runner clears old outputs and markers before starting a child. Exit code 124 is tested separately from an actual timeout. |
| Medium | Static decompilation and a public behavior description described the crash. | A verified dump now contributes exception details, available registers, fault module and RVA. Missing or invalid evidence is explicit. |
| Medium | The first breakpoint was always the loader's initial stop. | The launcher only consumes a first-chance stop on the primary thread inside the child's ntdll mapping. Other exceptions reach application handlers. |
| Medium | PE directory counts, section mappings and export names could be trusted. | Inspection checks file/image bounds, overlapping virtual sections, directory capacity, executable bytes, export aliases and forwarders. |
| Medium | An unknown application would eventually succeed if the dispatcher retried. | With Zword configured, a missing contract now starts evidence-based investigation and optional experimental compilation. Publication still requires independent acceptance. Without Zword, the driver records `application_contract_required`. |

The normal runner also limits inherited handles to its three standard streams.
The launcher identifies process architecture with `IsWow64Process2` where available,
with a fallback that also understands native x86 Windows. ARM64 and hybrid images
are not treated as ordinary x64 targets. Bootstrap failure receipts preserve the
installer stage and MinHook status.

The changed implementation is in [controller/abi.py](../controller/abi.py),
[controller/crash.py](../controller/crash.py), [controller/pe.py](../controller/pe.py),
[controller/model_agent.py](../controller/model_agent.py),
[controller/zword.py](../controller/zword.py),
[controller/inline_runtime.c](../controller/inline_runtime.c),
[host/startup.cpp](../host/startup.cpp), [host/runner.cpp](../host/runner.cpp), and
[host/acceptance.ps1](../host/acceptance.ps1).

## The calling convention fix

Calling conventions describe where arguments arrive, how a result returns, and
who removes stack arguments. A function can compile and still corrupt the process
if those rules disagree with its callers.

MSVC's C compiler does not accept the `thiscall` declarations Mender previously
generated. For a method described as `int method(void *this, int value)`, the new
entry is effectively:

```c
int __fastcall MenderAbiEntry(void *self, void *unused_edx, int value)
{
    (void)unused_edx;
    return MenderRepair(self, value);
}
```

The method's caller supplies `this` in ECX and `value` on the stack. Reserving EDX
prevents `fastcall` from taking `value` from that register. The adapter calls the
generated replacement through a normal C prototype and performs the appropriate
stack cleanup on return. The hook and exported entry both point to this adapter.

The original trampoline is opaque for this convention. Calling it would require
the reverse bridge; presenting it as a cdecl function pointer would be wrong.
This adapter solves argument delivery, not C++ object layout, ownership, adjustor
thunks, exception behavior or hidden aggregate-return arguments.

## What the crash dump can establish

`controller/crash.py` reads selected minidump structures by offset. It does not
load a multi-gigabyte dump into the model's context or treat the memory streams
as source code. An access violation summary includes the operation and accessed
address. The context flags decide which register groups are valid. A WOW64 dump
can describe an AMD64 operating system while carrying an x86 exception context;
the parser checks the context itself.

Runtime addresses are kept separate from file addresses. For example, a fault at
`0x7ff600001005` in an image mapped at `0x7ff600000000` has RVA `0x1005`. If the
matching file's preferred base is `0x140000000`, Zword needs `0x140001005`. Passing
the runtime address directly to a file decompiler would inspect the wrong place
or fail to find a function.

Matching timestamp, image size and checksum identifies a candidate file. It does
not prove that all loaded bytes were identical. The summary says so explicitly.
A crash in an allocator, string routine or fail-fast path can be the consequence
of corruption elsewhere. The model prompt now calls out that distinction.

## Windows validation

At this review checkpoint, the controller suite passed 56 tests, with real MinGW
compilation and the actual Zword MCP integration enabled (24.343 seconds). All 12 native Windows checks passed,
including the host-to-controller acceptance receipt roundtrip. Native components were also compiled with MSVC
14.44.35207 and Windows SDK 10.0.26100.0 in the dedicated Windows VM.

[tests/windows_binary_review.py](../tests/windows_binary_review.py) builds its
fixtures and replacement DLLs during execution. It checks actual x64 and WOW64
minidumps, output truncation, stale timeout markers, Unicode startup paths, handled
TLS breakpoints, duplicate DLL basenames, module lifetime, and x86 calling
conventions. The fixture uses Windows APIs and static assertions against SDK
structure layouts. Its replacements are test inputs for hook and ABI mechanics;
this is not a benchmark of autonomous diagnosis.

To reproduce the native checks in a disposable Windows environment, build the
worker from the current checkout, then run:

```powershell
.\tools\provision_windows_builder.ps1 -Config C:\MenderReview\worker.json
python .\tests\windows_binary_review.py --config C:\MenderReview\worker.json --output C:\MenderReview\results
```

Use `--only TEST_NAME` to repeat one failed check. Keep its earlier receipt when
investigating a failure; a corrected test harness is not evidence that the earlier
run succeeded.

The tests also exposed very short functions without usable patch padding. MinHook
correctly refused those sites. The hookable identity probe now has a memory operand
so it exercises a real prologue, including a RIP-relative operand on x64. The
installer preserves the original failure status instead of claiming every function
can accept an inline jump.

## Limits that still matter

**Publication still needs a behavior specification and a trustworthy ABI.**
The [investigation stage](unknown-binary-investigation.md) can now propose a
function boundary and signature without a supplied contract. Evidence references
show what the model inspected; they do not prove its inference correct. Current
contracts also need representative workloads, resources and working-directory
setup; command-line fixtures do not establish that a GUI application or service
is healthy.

The deployment currently selects one repair DLL for an application build. A new
bug must be added to the existing regression contract; replacing that contract
with tests for only the newest bug could lose coverage of earlier repairs.
General composition of independent fixes across multiple functions remains work
for the patch format and installer.

**The entry breakpoint is too late for some bugs.** TLS callbacks and initial DLL
initializers have already run. A crash there, or in a DLL loaded later, needs a
different installation point. The current launcher will not make an unavailable
module appear by loading it early and changing application initialization order.

**JIT, unpacked and self-modifying application code are outside scope.** For the
supported file-backed code, pre-existing hooks can still change loaded behavior.
Hashing a file and checking a short entry prefix cannot establish the identity
of an entire running function.

**Concurrency and unwind behavior need application-specific proof.** MinHook's
thread handling does not establish that changing a function's semantics is safe
for threads already using its state. Original-trampoline calls still require
unwind review. Aggregate/vector/variadic ABIs and complex C++ semantics remain
outside the supported scalar contract. Automatic x86 release remains disabled by
policy even though the convention tests now pass.

**Windows may reject the mechanism.** Protected processes, dynamic-code policy,
code-integrity policy, ARM64/ARM64EC, and unsupported prologues are compatibility
boundaries. This review adds diagnostics and rejection checks; it does not disable
those policies or claim compatibility with them.

**A small patch is not necessarily a simple change.** The existing lexical
complexity score can miss state changes hidden in helper calls, ownership changes
and concurrency effects. It is a triage tool. Independent Windows acceptance and
review remain necessary, especially for allocation, lifetime and synchronization
bugs.

Upgrade the native runner and host scripts together. New validation receipts
contain `capture_complete`; older receipts must be regenerated rather than silently
assumed to contain complete output.

## Reference evidence

WinAPIDB was queried read-only. Its SDK declarations identify package
`Microsoft.Windows.SDK.CPP` 10.0.28000.2705; the native tests used the separately
installed SDK version listed above. Header declarations establish spelling and
layout candidates. The compiled assertions and Windows executions check the
layouts and behavior used here.

- Module ambiguity and reference lifetime: `sdk/libloaderapi/nf-libloaderapi-getmodulehandleexw.md`, [GetModuleHandleExW](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandleexw).
- Snapshot behavior: `sdk/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot.md`, [CreateToolhelp32Snapshot](https://learn.microsoft.com/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot).
- Debugger event/handle lifetime: `sdk/debugapi/nf-debugapi-waitfordebugevent.md`, [WaitForDebugEvent](https://learn.microsoft.com/windows/win32/api/debugapi/nf-debugapi-waitfordebugevent).
- Architecture identity: `sdk/wow64apiset/nf-wow64apiset-iswow64process2.md`, [IsWow64Process2](https://learn.microsoft.com/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2).
- Exception stream: `sdk/minidumpapiset/ns-minidumpapiset-minidump_exception_stream.md` and SDK `um/minidumpapiset.h`, [MINIDUMP_EXCEPTION_STREAM](https://learn.microsoft.com/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_exception_stream).
- Handle inheritance: `sdk/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute.md`, [UpdateProcThreadAttribute](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
