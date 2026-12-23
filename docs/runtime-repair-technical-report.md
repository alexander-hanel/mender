# Mender: technical implementation notes

These notes describe the current code, the machine-code changes it makes, and the
evidence retained for each repair. They are source material for the article.
The earlier experiment notes, all fifteen complete repair listings, and their
build and test records are preserved after the implementation sections.

## 1. What Mender changes

- Mender replaces a selected function in a Windows process with newly compiled
  native code. The executable on disk remains unchanged.
- An agent uses the exact executable, available DLLs, a crash dump, decompiled
  code, and instructions to propose a correction. The compiler produces a repair
  DLL for that incident. There is no lookup table of fixes for the crash classes.
- A native startup debugger loads the DLL, calls its installer, detaches, and
  resumes the application's main thread. Later calls to the selected function
  enter the replacement through an inline branch.
- The ordinary deployment path repairs a **subsequent launch**. The postmortem
  debugger captures the failed process; it does not repair its damaged state or
  resume the faulting instruction.
- The historical Workstation Service experiment used a separate attachment
  adapter against a running service. That experiment is not a general attach
  mode implemented by `host/startup.cpp`.

```mermaid
flowchart TD
    A[Application crashes] --> B[Capture original exception and dump]
    B --> C[Upload executable, modules and incident metadata]
    C --> D[Agent investigates with Zword and dump reads]
    D --> E[Select target, recover signature, generate C]
    E --> F[Compile an experimental repair DLL on Windows]
    F --> G{Independent acceptance and release checks pass?}
    G -->|Yes| H[Publish repair for the exact binary]
    G -->|No or no contract| I[Keep candidate and report for review]
    H --> J[Start a new process under the startup debugger]
    J --> K[Load DLL, install hook, detach and resume]
```

## 2. Components and execution locations

| Component | Runs where | Responsibility and source |
| --- | --- | --- |
| Crash capture | Windows host, native C++ | AeDebug attachment, original exception capture, dump writing and WER handoff: [host/postmortem.cpp](../host/postmortem.cpp). |
| Host management | Windows host, PowerShell | Enrollment, collection, upload, patch download and launch integration: [host/install.ps1](../host/install.ps1), [host/agent.ps1](../host/agent.ps1), [host/launch.ps1](../host/launch.ps1). |
| Controller and library | Controller, Python | Incident storage, candidate construction, validation receipts and publication: [controller/server.py](../controller/server.py), [controller/mcp.py](../controller/mcp.py). |
| Model driver | Controller, Python | Model requests, Zword tool calls, investigation and repair attempts: [controller/model_agent.py](../controller/model_agent.py), [controller/zword.py](../controller/zword.py). |
| Discovery prompt and proposal checks | Controller, Python | Infer a target and signature when no application contract exists: [controller/discovery.py](../controller/discovery.py). |
| Compiler worker | Windows build host | Compile C and link the DLL using MSVC or clang-cl and the Windows SDK: [controller/windows_build.py](../controller/windows_build.py). |
| Startup debugger | Windows host, native C++ | Hold the main thread, load the DLL, bootstrap the hook, detach and resume: [host/startup.cpp](../host/startup.cpp). |
| Repair runtime | Inside the application, native C | Verify the target and install MinHook: [controller/inline_runtime.c](../controller/inline_runtime.c). |
| Hook library | Inside the application, native C | Decode and relocate entry instructions, create the trampoline, change the branch: [vendor/minhook-1.3.4/src/trampoline.c](../vendor/minhook-1.3.4/src/trampoline.c), [vendor/minhook-1.3.4/src/hook.c](../vendor/minhook-1.3.4/src/hook.c). |
| Process runner | Windows host, native C++ | Supervise test execution and capture output: [host/runner.cpp](../host/runner.cpp). |

Python orchestrates analysis and build jobs. Once installed, the repair executes
as native machine code inside the application. Calls through the hook do not
make an MCP request or contact the model.

## 3. Capturing the original crash

There are two collection paths: configured WER LocalDumps and optional AeDebug
capture before WER finishes. The latter is implemented as follows:

1. The installer registers architecture-specific postmortem executables in the
   x64 and x86 AeDebug registry views. Registration is machine-wide; the capture
   executable checks the application's enrolled full path before attaching.
2. Windows supplies the process ID, an inherited WER event, and the address of
   `JIT_DEBUG_INFO`. Here that Windows structure means postmortem debugger
   information; it does not mean the application contains JIT-generated code.
3. Mender reads the saved exception record and CPU context from the target. The
   debugger's own attach breakpoint is not substituted for the original crash.
4. It attaches with `DebugActiveProcess`, disables kill-on-debugger-exit, and
   writes a dump using `MiniDumpWriteDump`. The copied exception information is
   local to the capture process, so `ClientPointers` is `FALSE`.
5. A completed `.partial` dump is published as `.dmp`. A separate capture receipt
   records the original exception, capture status, attachment, detach and time.
6. Mender continues the pending attach event, detaches, and exits without signaling
   WER's completion event. It does not claim the original failure was handled.

Microsoft describes this unsignaled-event exit as a way to let WER continue.
[Microsoft: Enabling Postmortem Debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/enabling-postmortem-debugging).
LocalDumps documentation separately warns that automatic debugging suppresses
local dump collection. The lab observed LocalDumps after Mender's handoff, but
Mender keeps its own dump rather than depending on that result on every host.
[Microsoft: Collecting User-Mode Dumps](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps).

- PID plus process creation time identifies a process lifetime; a file lock
  suppresses duplicate captures. Collector metadata groups matching AeDebug and
  LocalDumps evidence into one incident where the needed identity is available.
- Capture has a short watchdog because the crashed process is waiting for the
  debugger. AI analysis happens later and has no default analysis deadline.
- This path preserves evidence. It does not recover partially completed writes,
  restore heap invariants, or reconstruct application state after a fatal fault.

Implementation detail: [docs/postmortem-capture.md](postmortem-capture.md).

## 4. Addresses and evidence identity

Three address forms occur during one investigation:

| Address | Meaning | Used by |
| --- | --- | --- |
| File offset | Position of bytes in the PE file; mapped through section headers. | Reading the original entry bytes. |
| RVA | Offset from the image base. Stable for the same binary build. | Target identification and patch manifests. |
| Virtual address | Image base plus RVA. The loaded base can differ from the preferred PE base. | Zword uses the preferred-image address; dump reads use the actual process address. |

```text
target RVA          = analysis address - preferred PE image base
installation address = actual loaded module base + target RVA
```

- `controller/crash.py` extracts the exception, CPU registers, module information
  and candidate fault RVA. WOW64 thread contexts are decoded as x86.
- `controller/dump_memory.py` reads captured ranges from Memory64, MemoryList and
  thread-stack descriptors. It verifies bounds and the dump identity. A request
  can return missing or partial memory; uncaptured bytes are not invented.
- Stack bytes alone are not an unwound call stack or proof of argument values.
- A matching module name or timestamp alone is insufficient. The workflow binds
  incident inputs and candidates to file hashes and checks the target entry.
- A file hash and short loaded-entry comparison do not prove that every byte of
  the mapped image equals the file. JIT-generated, unpacked and self-modifying
  application code remain outside the project's scope.

## 5. How the agent selects and reconstructs a repair

There are two inputs to the model workflow:

| Application information available | Driver behavior |
| --- | --- |
| Independent contract with target signature and required behavior | Investigate the specified target, generate a candidate, then use the separate acceptance workflow. |
| Executable and crash evidence without a contract | Investigate the failure, propose a target, infer its signature and behavior, and optionally compile an experimental DLL. Stop before automatic execution and publication. |

The discovery prompt asks for the likely cause, function to replace, argument and
return types, calling convention, proposed behavior, assumptions and validation
needs. Target, signature and behavior each have evidence references and a model
confidence assessment. Confidence is recorded as an unverified judgment.

The model can make these calls through the driver:

| Tool | Information obtained |
| --- | --- |
| `zword_tool_schema` | Current schema for a configured Zword operation. |
| `zword_call` | Decompilation, instructions, function lookup, callers or callees for a hash-selected incident module. |
| `read_analysis_artifact` | Another byte page of an already saved result. |
| `read_crash_memory` | Up to 4,096 captured bytes at an address in the dump. |

Mender supplies binary paths itself and verifies returned binary identity. A
proposal must select a function actually decompiled in the chosen module;
invented references, schema reads and failed decompilations do not satisfy that
check. The driver derives its RVA and expected entry bytes from the PE file.

Reconstruction requires more than translating pseudocode into C:

- Follow the caller to determine what an error return means and whether it is
  propagated, ignored, converted or followed by cleanup.
- Recover signedness, widths and pointer indirection from instructions and call
  sites. A decompiler's inferred `int64_t` is not proof of a 64-bit interface.
- Identify allocation ownership, handle lifetime, thread interactions, global
  state and observable side effects. Preserve the useful work on valid inputs.
- Account for helper calls and imports. An unnamed decompiler helper is not a
  callable symbol automatically available in the generated DLL.
- State which behavior is inferred. Tests created solely from the model's own
  proposed answer cannot independently establish that the answer is correct.

In the discovery path, replacement generation uses a second model conversation
and reexamines the selected function. The generated C is compiled during the run.
Unsupported signatures remain in the proposal with the compilation gap recorded.
The source and prompt are [controller/model_agent.py](../controller/model_agent.py)
(`SYSTEM`, `ZWORD_SYSTEM`) and [controller/discovery.py](../controller/discovery.py)
(`DISCOVERY_SYSTEM`).

## 6. Calling conventions and the generated C interface

**ABI means application binary interface.** For a replacement function it defines
argument locations, return-value representation, stack rules and preserved
registers. It is a property of the compiled program.

The ABI record contains architecture, convention, scalar return and argument
types, module name and hash, expected entry bytes, and either a symbol or RVA.
`controller/abi.py` generates `patch_abi.h` from this record. The repair is compiled
with that header, so a conflicting C declaration produces a compiler error.

| Target | Current interface support |
| --- | --- |
| Windows x64 | `win64`; aliases such as `microsoft_x64` are normalized during discovery. |
| Windows x86 | `cdecl`, `stdcall`, `fastcall`, and an adapter for `thiscall`. |
| Data types | Signed and unsigned 8/16/32/64-bit integers, pointers, `float`, `double`, and a `void` return; up to sixteen arguments. |
| Additional ABI work needed | Variadic functions, vector conventions, aggregate arguments/returns and their hidden parameters. |

For ordinary Windows x64 calls, the first four integer/pointer positions use
`RCX`, `RDX`, `R8`, `R9`; floating-point positions use the corresponding XMM
registers. Later arguments are on the stack. The caller reserves 32 bytes of
shadow space. At function entry, the fifth argument starts at `[RSP+0x28]`, after
the return address and shadow space. Scalar integer results use `RAX` or its
appropriate subregister; floating-point results use `XMM0`. A correct prototype
lets the compiler implement alignment and register preservation.
[Microsoft: x64 Calling Convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170).

The x86 distinction changes actual stack behavior: `cdecl` uses caller cleanup;
`stdcall` uses callee cleanup. `fastcall` passes eligible leading arguments in
registers. For `thiscall`, Mender generates a `fastcall` entry with `this` in ECX
and a dummy EDX argument; it forwards the explicit stack arguments to a `cdecl`
C body. The exported entry and hook destination both use this adapter. Its
original trampoline is deliberately an opaque pointer: calling it would require
a reverse adapter that is not implemented.

The header declares two repair-provided functions:

```c
/* Illustration for a recovered int32_t function(uint32_t) signature. */
int MenderPatchPrepare(void); /* Return 1 when ready, 0 on preparation failure. */
int32_t MENDER_TARGET_CALL MenderRepair(uint32_t requested_bytes);
```

`MenderPatchPrepare` runs once during installation. `MenderRepair` runs on each
redirected call. A valid declaration checks consistency between records and C;
it cannot prove that the inferred signature matches the original instructions.

## 7. What is compiled, and when

1. Save the agent's C source, diagnosis, uncertainty and target ABI with the
   incident. `build_shim(mode="inline")` constructs the build request.
2. Generate `patch_abi.h` and a wrapper that includes the header before `shim.c`.
3. Compile that wrapper, `controller/inline_runtime.c`, and the bundled MinHook
   sources as separate translation units. Repair-source macros cannot rewrite
   the installer checks in its separate compilation unit.
4. Link the native DLL. The Windows worker uses C11, `/O2`, `/MT`, debug information,
   and linker options including `/DYNAMICBASE` and `/NXCOMPAT`. x86 export aliases
   account for convention-specific name decoration.
5. Retain source, ABI header, compiler diagnostics, DLL, hashes, toolchain identity,
   and the build receipt under the candidate identity.

The Windows builder verifies that its shared runtime and MinHook identity match
the controller's request. Native MSVC or clang-cl with the Windows SDK is the
default. Linux cross compilation is an explicitly selected fallback.

Two different byte-generation steps occur:

- **Build time:** the compiler emits the replacement function and installer into
  a normal Windows DLL. It supplies the DLL's normal code and unwind metadata.
- **Installation time:** Windows relocates the DLL; MinHook decodes the original
  entry, allocates nearby executable storage, relocates displaced instructions,
  and calculates jumps using the addresses in this process.

The model does not hand the installer a fixed jump address from a previous run.
The resulting shim is an ordinary native DLL containing the compiled correction
and installation support; it is not a Windows Application Compatibility `.sdb`.

## 8. Startup debugger: the exact sequence

`host/launch.ps1` routes an enrolled launch through the architecture-matched
`mender-startup` executable. Deployments must integrate that launcher into the
application's launch path. AeDebug enrollment alone does not intercept future
launches.

1. Open the application and repair DLL with read-only sharing, hold the handles,
   and verify their expected hashes. These handles deny subsequent write/delete
   opens while the verified files are in use.
2. Call `CreateProcessW` with `DEBUG_ONLY_THIS_PROCESS`. The launcher debugs its
   newly created child; it does not become the debugger for every descendant.
3. At `CREATE_PROCESS_DEBUG_EVENT`, read the child's loaded PE headers. Save the
   byte at `loaded_base + AddressOfEntryPoint`, then write `INT3` there.
4. Consume the initial loader breakpoint only when attributed to the primary
   thread's `ntdll` mapping. Pass other first-chance exceptions to application
   handlers; abort setup on an unhandled second-chance fault or process exit.
5. When the entry breakpoint fires, restore its byte and reset RIP/EIP to the
   entry address. Add an explicit suspension to the primary thread before
   continuing the debug event, keeping it stopped while installation proceeds.
6. Reject mismatched architecture and a dynamic-code policy that prohibits the
   required executable-memory changes. The launcher does not disable that policy.
7. Copy the DLL path into child memory. Resolve `LoadLibraryW` through its actual
   owning system module and module-relative offset, then run it in a remote thread.
8. Continue servicing debug events while the remote thread executes. Thread and
   DLL notifications can otherwise prevent that thread from finishing.
9. Locate the loaded repair by its full path. Obtain the bootstrap export RVA
   from a local mapping created with `DONT_RESOLVE_DLL_REFERENCES`; call the
   corresponding address in the child. Loading has completed, so installation
   happens outside `DllMain` and its loader-lock context.
10. Require bootstrap success. Call `DebugActiveProcessStop`, then release the
    primary thread's explicit suspension. Save an installation/detach receipt.
    The launcher waits for process exit without continuing to debug it.

```mermaid
sequenceDiagram
    participant L as Startup debugger
    participant P as Application main thread
    participant W as Remote loader/bootstrap thread
    participant D as Repair DLL
    L->>P: Create debugged child and set entry INT3
    P-->>L: Entry breakpoint
    L->>P: Restore byte and IP, then explicitly suspend
    L->>W: LoadLibraryW with child-memory DLL path
    W->>D: Windows loads DLL
    W-->>L: Loader thread exits
    L->>W: Invoke MenderPatchBootstrap
    W->>D: Verify target, prepare, create and enable hook
    W-->>L: Installation status
    L->>P: Detach debugger, then resume main thread
    P->>D: Later function call reaches MenderRepair
```

The remote thread's exit status is a `DWORD`; it cannot hold a full x64 module
address. The launcher enumerates modules to obtain that address. A setup failure
terminates its child and writes the failed stage plus Win32/bootstrap status.
Startup and remote-call waits remain bounded because an application is held at
entry; these are separate from the unlimited-by-default model investigation.

TLS callbacks and DLL initialization run before the executable entry point.
A failure there can precede installation. A target DLL loaded only much later
is also not covered by the current one-time bootstrap.

## 9. The in-process installer and target checks

`MenderPatchBootstrap` retains the repair DLL for the process lifetime and invokes
`MenderPatchInstallV2`. The installer performs these operations in order:

1. Enumerate modules using Unicode names. Take a module reference before
   inspecting a candidate with the requested basename.
2. Open its backing file, recover the preferred PE image base, and calculate
   the file hash from that handle. Keep the verified file open against writes
   and deletion. Reject two identical matching mappings as ambiguous.
3. Resolve the symbol or `loaded_base + target_rva`. Check that it lies in the
   expected committed executable image region and contains the expected prefix.
4. Normalize loader base relocations before comparing loaded and file bytes.
   The code supports `DIR64` on x64 and `HIGHLOW` on x86, including a prefix
   that ends inside a relocated operand. It reads the complete operand, undoes
   the load delta, and compares only the relevant bytes.
5. Call `MenderPatchPrepare`; a zero result cancels installation.
6. Call `MH_Initialize`, `MH_CreateHook`, then `MH_EnableHook`. Hook creation
   supplies the trampoline address as `MenderOriginal`.

Failure receipts distinguish target selection, entry verification, preparation,
MinHook initialization, creation and activation. `hook_status` preserves the
underlying MinHook status instead of reporting every failure as a generic error.
The expected prefix is 5–32 bytes. Its length is an identity check, not a request
to overwrite that many bytes.

## 10. Entry branch, relay, repair body and trampoline

| Piece | Purpose |
| --- | --- |
| Entry branch | Replaces the beginning of the original function and redirects calls. |
| x64 relay | Nearby branch destination that can reach the repair DLL at an arbitrary x64 address. |
| `MenderRepair` | Newly compiled correction. This is where the replacement logic lives. |
| Original-function trampoline | Relocated original entry instructions followed, where needed, by a jump back into the original body. |

Calling the original entry after enabling the hook would enter the replacement
again. `MenderOriginal` points to the trampoline, giving a wrapper a distinct way
to call the original body. A full replacement does not need to call it.

For a normal x64 MinHook entry, the entry branch is five bytes:

```text
E9 <signed 32-bit displacement>
displacement = relay_address - (entry_address + 5)
```

The relay must be reachable by that relative branch. It uses an indirect absolute
jump, with an eight-byte destination following the six-byte instruction:

```asm
; Schematic layout, not a dump of one process's allocated relay.
entry:
    jmp relay                    ; E9 rel32
relay:
    jmp qword ptr [rip + 0]       ; FF 25 00 00 00 00
    dq address_of_MenderRepair
```

MinHook decodes whole instructions from the original entry. For a displaced
prefix of length `N`, the trampoline reproduces their behavior and resumes the
original body at `entry + N`. `N` is determined by instruction boundaries; it is
not always five. RIP-relative references, relative calls and branches require
relocation. Unsupported forms, oversized relocation sequences, or a site too
short for a branch without usable hotpatch padding can make creation fail.

The Workstation experiment provides a concrete five-byte example:

```asm
; Original wkssvc.dll entry at RVA 0x302a4:
48 89 5c 24 20     mov [rsp+20h], rbx
55                 push rbp              ; RVA 0x302a9
56                 push rsi
57                 push rdi

; Logical original-function trampoline for this prefix:
mov [rsp+20h], rbx
jmp qword ptr [rip+0]
dq loaded_wkssvc_base + 0x302a9
```

This is derived from the recorded entry and the bundled MinHook implementation.
The experiment did not separately dump the allocated trampoline's runtime bytes.

```mermaid
flowchart TD
    C[Original caller] --> E[Function entry branch]
    E --> R[x64 relay]
    R --> P[Compiled MenderRepair]
    P -->|Full replacement| F[Return to original caller]
    P --> W[Optional wrapper calls MenderOriginal]
    W --> T[Trampoline executes displaced original instructions]
    T --> O[Original body at entry plus displaced length]
    O --> K[Return to repair for further checks]
    K --> F
```

The entry branch and relay use `JMP`, so they preserve the original caller's
return address. A wrapper's `CALL` through the trampoline adds its own return
address, allowing the original body to return to the wrapper before the wrapper
returns to the caller. That distinction enabled the service experiment's
call-site filter using the original return address.

## 11. Installing while threads exist, unwinding, and lifetime

- During activation MinHook enumerates other threads, attempts to suspend them,
  and maps recognized instruction-pointer positions between the displaced entry
  and trampoline. It changes protection, writes the entry jump, restores
  protection, flushes the instruction cache, and resumes suspended threads.
- This is not a transaction over all application state. Threads may already be
  inside the original function; concurrent thread creation and unrecognized
  execution positions need additional testing. Holding the primary thread at
  entry reduces exposure but does not prove that no other thread exists.
- The compiled DLL has compiler-generated unwind information. A dynamically
  allocated trampoline is at a different address and is not automatically
  covered by the original function's unwind records.
- The bundled runtime does not register unwind metadata for these trampolines.
  Consequently, ordinary returns passing tests do not establish correct exception
  unwinding, stack walking or profiling while a thread is in relocated code.
  This is why `MenderOriginal` use is flagged for review by the release policy.
  [Microsoft: x64 Exception Handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170).
- Full replacement avoids calling the trampoline on the ordinary repaired path.
  It does not remove every installation race or prove general compatibility
  with process mitigations and exception behavior.
- Startup repairs keep both the repair DLL and target module resident. Detach
  removes the debugger relationship, not the jump or DLL. The startup path refuses
  live removal; rollback selects a different repair for a later launch.
- `MenderPatchRemoveV2` exists for controlled non-startup use after the caller has
  independently established that no thread can execute the affected code.

## 12. Validation, release and reports

The implementation keeps three outcomes distinct: a plausible proposal, a
compiled candidate, and a repair that passed independent acceptance.

- An acceptance contract identifies the original binary, target ABI, required
  behavior and cases. It includes a reproducing case and healthy regressions;
  cases run repeatedly on Windows.
- Validation checks the original failure, repaired exit/timeout behavior, exact
  normalized output, complete output capture, optional output-file hashes,
  installation and debugger detach. Resource and lifecycle probes add coverage
  where the application needs them.
- The controller binds the validation receipt to the candidate, source and
  contract. Publication also checks diagnosis, target agreement and release
  policy. A model statement that tests passed does not supply the receipt.
- The current source-complexity metric is `ceil(C_tokens/40) + 3*branches +
  15*loops`. The default thresholds are 30 points and 800 C lexical tokens.
  These are source-review criteria, separate from model response-token settings.
  Ownership, threading, side effects, exception control, x86 and original-trampoline
  use can also require review. The heuristic does not prove program semantics.
- Reports retain the hypothesis, uncertainty, selected function/signature,
  replacement source, build identity, diagnostics, test results, publication
  identity and installation receipt. Raw dumps and analysis transcripts remain
  in storage. Producing this evidence is not the same as submitting a vendor report.

Source: [controller/policy.py](../controller/policy.py),
[controller/server.py](../controller/server.py),
[docs/host-workflow.md](host-workflow.md).

## 13. MCP, context size and long investigations

Interactive MCP clients use `mender-mcp` for incidents, evidence, proposals,
builds and candidates. The automatic driver separately starts Zword and exposes
its analysis tools to the configured model. An interactive client can connect
its own decompiler/debugger alongside Mender.

- Start with `list_incidents`, `get_incident`, `list_modules` and `inspect_target`.
  Use `record_analysis` and `build_shim` for an explicitly supplied repair.
- Use `get_investigation` for the inferred-target summary and
  `read_investigation_artifact` for the complete report, evidence index and cited
  pages. Retain `run_id` and follow byte offsets so later pages describe the
  same investigation.
- The automatic model request has a default 32,768-byte context budget; tool
  replies are at most 8,192 bytes. Older complete exchanges can leave the prompt,
  while their evidence stays on disk and can be read again.
- Analysis has no default wall-clock deadline, tool-call quota, model-request
  timeout, MCP-request timeout, or forced final-answer window. Mender omits a
  response-token limit unless configured; the model provider can impose its own.
- The dispatcher renews its job lease while analysis runs. Optional limits
  remain available, including hours-long timeouts. Older numeric configurations
  continue to apply until removed or set to `null`.
- A new CLI invocation currently starts a new investigation. Reusing saved
  work through the library is possible, but automatic resume of every interrupted
  investigation is not implemented.

Configuration and prompt details: [docs/zword-analysis.md](zword-analysis.md).

## 14. Measurements and what they establish

These are separate experiments, with different information supplied to the
agent. Their pass counts should not be combined into an accuracy claim.

| Experiment | Information available | Recorded result |
| --- | --- | --- |
| Fourteen Windows fixture classes, x86 and x64 | Fixture source, interfaces and expected behavior available during investigation. | Final 28/28 function/architecture combinations; 270 acceptance executions and 10,600 additional measured calls. Tests exercised the repair machinery with known interfaces. |
| Workstation Service bounds guard | Supplied bug report, debugger/decompiler evidence and controlled service requests. | Page heap reproduced the original failure twice. The installed guard accepted eight and rejected sixteen of 24 requests without another crash. Error propagation and trampoline unwind behavior remained unresolved; no automatic release. |
| Three unfamiliar-binary fixtures | Executables, dumps and metadata only; source, maps and acceptance expectations withheld from the model. | File-mapping repair built and passed eight repaired runs. Guard-page indexing and missing-environment-variable cases produced no validated repair. |

For the successful unfamiliar-binary case, investigation, C generation and the
Windows build took **393.568 seconds**. Eight patched runs plus two healthy
original runs took **2.36 seconds**. That is about **6 minutes 36 seconds** for
those stages together. It is one completed example, not a reliable average.
Unsuccessful attempts took roughly 3–15 minutes, several ending at the old limits.
All attempts and a stopped continuation consumed about 65 minutes in that experiment.
No timing sample with the new unlimited defaults establishes a typical duration yet.

The latest controller regression suite ran 72 tests: 70 passed and two optional
integration checks were skipped. This documentation update does not rerun the
Windows experiments or turn their historical results into new validations.

Detailed records: [docs/repair-evaluation.md](repair-evaluation.md),
[docs/wkst-repair-evaluation.md](wkst-repair-evaluation.md), and
[docs/unknown-binary-investigation.md](unknown-binary-investigation.md).

## 15. Implementation limits to carry into the article

| Limit or assumption | Practical consequence |
| --- | --- |
| Intended behavior is not recoverable from a crash alone. | A patch can stop the exception while returning the wrong result or skipping useful work. |
| Signature recovery is inferred. | Wrong argument widths, hidden parameters, cleanup rules or object layout can introduce a new crash. |
| Installation occurs at executable entry. | TLS/loader failures can happen too early; later-loaded modules can be absent at bootstrap. |
| Target bytes and instruction relocation must be supported. | A short or unusual entry may be unhookable; an updated binary requires fresh identity checks and evaluation. |
| Dynamic-code restrictions or protected targets may prevent loading/patching. | Current installation fails; the project has no general mitigation bypass. |
| Existing calls and shared state are not rolled back. | Patching a running service cannot undo corruption already caused by earlier calls. |
| Original trampolines lack registered unwind metadata. | Wrapper repairs need additional exception and stack-walk work before automatic release. |
| Startup repairs are process-lifetime installations. | Rollback takes effect on another launch; live removal is not the deployment mechanism. |
| Model output can be incomplete or contradictory. | Correct diagnosis, correct target selection, generated source and successful compilation are separate stages. |
| The controller and launcher need deployment integration. | Enrolling crash collection does not automatically route every application or service launch through the repair. |


## Earlier experiment notes

<details>
<summary>Original experiment narrative, disassembly, diagrams and results</summary>

### Repairing a Windows process while it runs

*Mender · December 22, 2026*

The first repair was a missing null check. A small Windows program asked
`VirtualAlloc` for zero bytes, received a null pointer, and tried to write 42
through it. Fixing the C function took a few lines. Getting those lines into an
unchanged executable meant recovering the function's interface, compiling a DLL,
and redirecting calls to the replacement.

The more interesting test came later, in the Windows Workstation Service. A
password decoder tried to copy 512 bytes from a buffer with only twelve bytes
left. Mender installed a check in the service and detached the debugger. The
service then handled the test requests without crashing. But the RPC calls still
reported success, even when the repair rejected the input. An outer wrapper was
throwing away the decoder's error code.

That result is a good place to start understanding this project. Mender can
change what a running function does. Deciding whether that change fixes the
application requires following the callers, ownership rules, and error paths
around it.

This article follows the repair from decompiler output to compiled code, through
the entry hook and trampoline, and into the tests that checked its behavior.
The experiments covered fourteen small Windows programs on both x86 and x64,
followed by the Workstation Service. Complete repair sources are included at the
end.

### The first crash

The allocation failure shows the whole problem in five lines. Zword's
decompiler output reduced to this sequence, with simpler local names:

```c
data = VirtualAlloc(0, requested_bytes, 0x3000, 4);
*data = 42;
result = *data;
VirtualFree(data, 0, 0x8000);
return result;
```

The store follows the allocation immediately. There is no branch for a failed
allocation. The zero-size input reliably reaches that store with `data == NULL`.

The intended error behavior came from the test application's specification:
return `-1` if allocation fails. For a valid size, the function must still
allocate memory, write 42, read it back, and free the allocation. That last part
matters. Replacing the function with `return 42` would make a weak output test
pass while removing the work the function was supposed to do.

Here is the central part of the replacement:

```c
if (!bytes) return -1;
volatile unsigned char *data = (unsigned char *)VirtualAlloc(
    0, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
if (!data) return -1;
data[0] = 42;
int32_t result = data[0];
if (!VirtualFree((void *)data, 0, MEM_RELEASE)) return -1;
return result;
```

The decompiler helped locate the missing check, but it did not supply everything
needed to compile the repair. It inferred a 64-bit return value; the function's
interface returned a 32-bit integer. Other examples had incomplete pseudocode
or calls to unnamed helper functions. For the numeric parser, following one of
those helpers exposed the `invalid stoi argument` and `stoi argument out of range`
paths that explained the process termination.

Mender used Zword through MCP, the Model Context Protocol: the agent requested
function-level analysis, inspected the returned code and instructions, and wrote
replacement C. The Windows compiler produced new patch bytes during the
investigation. There was no table of prebuilt fixes for the test cases.

The fixture source and expected behavior were available during this work. That
made it possible to check the decompiler's interpretation. These tests measured
the repair machinery with known interfaces; they did not establish that an agent
can infer the purpose of any unfamiliar function from a crash dump alone.

### Compiling a replacement that the caller can use

A replacement has to fit the original function at the machine-code level. This
is its **application binary interface**, usually shortened to **ABI**. The ABI
defines where arguments go, how results come back, and which parts of the stack
and registers a function must preserve. It is a general property of compiled
code, shared by the application and its replacement.

For the allocation example, the replacement accepts one unsigned 32-bit size
and returns a signed 32-bit result. On Windows x64, that integer argument arrives
in `ECX` and the result leaves in `EAX`. The compiler handles those details when
the declaration is correct. It cannot compensate for a declaration that describes
a different function.

The x86 builds made the calling convention especially visible. The fixture
functions used `__cdecl`, where the caller removes the arguments from the stack.
Windows thread callbacks used `WINAPI`, which means `__stdcall` on x86, where
the called function removes them. Confusing the two can leave the stack pointer
wrong after a return. A correct null check would then introduce a different crash.

Mender puts the recovered signature in a generated header and compiles the repair
against it. The build request also identifies the target DLL or executable, its
hash, the function's offset, and the original bytes expected at that offset. The
function offset is called an **RVA**, or relative virtual address. Adding it to
the module's loaded base gives the address in this process.

```mermaid
flowchart TD
    A["Crash evidence and function analysis"] --> B["Replacement C and matching function signature"]
    B --> C["MSVC compiles a repair DLL"]
    C --> D["Installer checks the target binary and entry bytes"]
    D --> E["Installer redirects the function entry"]
    E --> F["Run the failing input and valid controls"]
```

The repair DLL contains both the compiled replacement and a shared installer.
The installer uses MinHook to create the entry hook and, when needed, a path back
into the original function. Mender's native Windows debugger loads the DLL and
calls that installer. Once the debugger detaches, the hook remains active until
the process exits.

### A bounds error inside the Workstation Service

The service test used a Windows 11 VM running build `26300.9457`, with
`wkssvc.dll` version `10.0.26100.8521`. The Workstation Service ran in its own
`svchost.exe` process. A supplied bug report described a malformed password
buffer reaching it through `NetValidateName`.

After decryption, the password buffer begins with a four-byte length field. The
rest contains UTF-16LE data. If the complete buffer has `P` bytes and the field
claims `L` bytes of password data, the decoder needs to establish three things:

```text
P >= 4          enough bytes to read the length field
L is even       whole UTF-16 code units
L <= P - 4      the declared data fits after the header
```

The service checked that the length was even. It did not check that the declared
data fit in the buffer.

The small reproducer made the mismatch obvious: `P = 16`, `L = 512`. There were
twelve bytes of data after the header. The copy read 500 bytes beyond the buffer.

```mermaid
flowchart TD
    A["16-byte plaintext buffer"] --> H["4-byte header: claims 512 data bytes"]
    A --> D["12 bytes of data"]
    H --> C["Decoder copies 512 bytes from the data pointer"]
    D --> C
    C --> O["500 bytes read beyond the buffer"]
```

An out-of-bounds read does not always crash. With the ordinary heap, the small
trigger returned success and the service stayed alive. Two attempts with a
larger, 65,536-byte declared length also failed to produce the expected crash.
Those results were kept.

With full page heap enabled, the small trigger stopped the service twice. Page
heap makes accesses beyond allocations easier to catch by placing inaccessible
memory at allocation boundaries. Both dumps showed an access violation at
`ucrtbase!memcpy+0x17d`, called from
`wkssvc!WkstDecryptPasswordWithSessionKeyAES+0x29b`. The client received RPC error
`0x6be`. A valid control still worked under page heap.

This established a repeatable failure and a useful control. It also showed why
“it didn't crash” could not be the only test of the repair.

### Finding a place for the check

The password decoder called a lower-level data decoder. That helper returned
both the plaintext pointer and its actual size. Immediately after the call, the
password decoder already had a branch for a negative status, leading to cleanup
before it read the header.

That was enough to add the missing check without rewriting the decryption and
allocation code. The repair could call the original data decoder, examine its
output, and return an error to the password decoder if the buffer was malformed.
The caller would then take its existing cleanup path.

These are the relevant instructions from the password decoder. Addresses are
RVAs within the tested `wkssvc.dll`:

```asm
030776  call  0302a4          ; decode data
03077b  mov   rsi, [rsp+60h]   ; plaintext pointer
030780  mov   ebx, eax         ; save returned status
030782  test  eax, eax
030784  js    0307d3           ; negative status: go to cleanup
030786  mov   edi, [rsi]       ; read declared length
030788  test  dil, 1           ; check even byte count
03078c  jne   0306fe
        ; allocate destination and check allocation
0307ac  lea   rdx, [rsi+4]     ; source after length field
0307b0  mov   r8, rdi          ; copy the declared byte count
0307b3  mov   rcx, rax         ; destination
0307b6  call  038d0c           ; memcpy
```

Before writing the wrapper, the helper's eight arguments had to be accounted
for. On Windows x64, the first four integer or pointer arguments use registers;
later arguments use the stack. The locations below are at function entry,
before its prologue changes `RSP`.

| Argument | Meaning | Location | C type used by the repair |
| --- | --- | --- | --- |
| 1 | Ciphertext | `RCX` | `void *` |
| 2 | Ciphertext size | `EDX` | `uint32_t` |
| 3 | Initialization vector | `R8` | `void *` |
| 4 | Unused by this build | `R9` | `uint64_t` |
| 5 | Key | `[RSP+0x28]` | `void *` |
| 6 | Key size | Low 32 bits of `[RSP+0x30]` | `uint32_t` |
| 7 | Address receiving the plaintext pointer | `[RSP+0x38]` | `void *` |
| 8 | Address receiving the plaintext size | `[RSP+0x40]` | `void *` |

The stack offsets include the return address and the 32 bytes of shadow space
reserved by the caller. Before `call`, those last four arguments were at offsets
`0x20`, `0x28`, `0x30`, and `0x38`. The call pushed an eight-byte return address,
accounting for the difference. The fourth argument was forwarded at its full
width because the instructions gave no reason to narrow it.

After calling the original helper, the replacement checks the buffer as follows.
Diagnostic counter updates are omitted from this excerpt:

```c
unsigned char *plain = *(unsigned char **)plaintext_output;
uint32_t available = *(uint32_t *)size_output;
uint32_t declared = 0;
if (plain && available >= sizeof(declared)) {
    memcpy(&declared, plain, sizeof(declared));
    if (!(declared & 1) && declared <= available - sizeof(declared)) {
        return status;
    }
}
return (int32_t)0xc000000dUL;  /* STATUS_INVALID_PARAMETER */
```

The order matters. It checks for a complete header before subtracting four,
so a short buffer cannot underflow the remaining-size calculation. It uses
`memcpy` to read the length without requiring an aligned integer pointer. On
rejection, the original password decoder still owns the allocation and frees it
through the error branch shown above.

The data decoder has other callers, so the repair also checks its own return
address. It applies the password-format check only to the call returning to
`wkssvc + 0x3077b`. Other callers retain the original result, as do calls where
the original decoder already failed. This is a patch for that exact call site
in that exact binary.

### Following execution through the hook

At this point there are two functions: the original data decoder and the compiled
replacement. Calls still arrive at the original address. The entry hook changes
that first step into a jump to the replacement.

The replacement also needs to call the original decoder. Calling its old entry
address would simply hit the hook again and recurse. The **trampoline** provides
a separate route: it runs the original instructions displaced by the hook, then
jumps back into the original function after those instructions.

The new bounds check lives in the compiled repair function. The trampoline
preserves the beginning of the original function so that the repair can call it.

```mermaid
sequenceDiagram
    participant C as Password decoder
    participant H as Entry hook and relay
    participant R as Repair function
    participant T as Trampoline
    participant O as Original decoder
    C->>H: CALL decoder
    H->>R: JMP to repair
    R->>T: CALL original
    T->>O: Replay entry then JMP back
    O-->>R: Plaintext and status
    R->>R: Check the length
    R-->>C: Return status
```

In this build, the data decoder begins with a complete five-byte instruction:

```asm
; wkssvc.dll, RVA 0x302a4
48 89 5c 24 20    mov [rsp+20h], rbx
55                push rbp            ; RVA 0x302a9
56                push rsi
57                push rdi
```

MinHook can replace those five bytes with a relative jump to a nearby relay.
The relay then makes an absolute jump to the repair DLL, which may be too far
away for the entry's relative jump. The trampoline copies the displaced `mov`
and jumps back to `push rbp` at RVA `0x302a9`.

```asm
; E is the loaded address of the original decoder
E:
    jmp relay                       ; five-byte relative jump

relay:
    jmp qword ptr [rip+0]
    dq address_of_repair

original_trampoline:
    mov [rsp+20h], rbx               ; displaced instruction
    jmp qword ptr [rip+0]
    dq E + 5                        ; continue at push rbp
```

This layout follows from the saved entry bytes and the bundled MinHook 1.3.4
implementation. The evaluation did not capture the allocated trampoline's
runtime address or dump its bytes separately.

The entry and relay use jumps, so they do not push another return address.
The repair therefore sees the return address left by the password decoder's
original call. Its call to the trampoline does push a new return address,
allowing the original data decoder to return to the repair. After checking the
buffer, the repair returns to the password decoder. That is what makes the
return-address filter work.

Other prologues require more care. The installer cannot split a seven-byte
instruction just because it needs five bytes for a jump. It must move whole
instructions. Relative branches and x64 RIP-relative memory references must
also keep pointing at their original destinations after being moved. MinHook
handles supported instruction forms and rejects layouts it cannot relocate.
The Workstation prologue used the simple five-byte case above.

### Loading the DLL and letting the process continue

The fixture tests started each application under Mender's debugger. The launcher
stopped the main thread at the executable entry point, loaded the repair DLL,
installed the hook, detached, and resumed the thread. The executable on disk
needed no shim loader or other cooperation.

For the Workstation Service, an attachment adapter connected to the existing
service process instead. It checked the process and repair identities, checked
the process's dynamic-code policy, loaded the DLL, installed the hook, and
detached. No process mitigation was disabled for this test.

```mermaid
sequenceDiagram
    participant D as Mender debugger
    participant P as Target process
    participant R as Repair DLL
    D->>P: Attach and handle debugger events
    D->>P: Ask the Windows loader to load the DLL
    P->>R: DLL loaded
    D->>R: Call the installer
    R->>P: Check target bytes and install hook
    R-->>D: Installation result
    D->>P: Detach
    P->>R: A later call reaches the repair
    R-->>P: Return using the original function's ABI
```

Hook installation runs after loading has finished, outside `DllMain`. The
installer checks the target file hash and the loaded entry bytes before enabling
the hook. It retains both the repair DLL and target module in memory for the
process's lifetime. Detaching the debugger leaves the hook active; it does not
unload the repair.

There are two different kinds of relocation to account for. MinHook relocates
instructions into its trampoline. Separately, Windows may relocate absolute
addresses when it loads an image at a different base. The latter caused five
x86 startup tests to fail the entry-byte check during development: the loaded
bytes differed legitimately from the bytes in the file. The installer now
normalizes the relevant Windows relocations before comparing the expected
prefix, including prefixes that end partway through a relocated operand.

Neither installation route resumed a process from an already fatal crash. The
fixture route launched a fresh process; the service route patched a running or
restarted service before sending another triggering request. Reconstructing the
state of a process after a fatal exception was outside these experiments.

### Repairs that needed more than an error check

The rest of the fixture corpus tested problems that a null check cannot fix.
Two examples were especially useful because they could return the right number
while doing the wrong work.

In the asynchronous lifetime test, a caller started a worker, freed its input
page, and then signaled the worker to read it. An event enforced that ordering,
so the crash did not depend on a lucky scheduling race. The replacement kept the
worker and gave the shared state two owners: the caller and the worker. The last
owner to release its reference freed the page and closed the event.

```mermaid
sequenceDiagram
    participant C as Caller
    participant S as Shared state
    participant W as Worker
    C->>S: Allocate state and add a worker reference
    C->>W: Start thread
    W->>S: Read the value and store the result
    W->>S: Release worker reference
    W-->>C: Thread exits
    C->>S: Read result and release caller reference
    S->>S: Last owner frees state and closes the event
```

The deadlock test used two workers taking two locks in opposite orders. Each
worker waited until the other held its first lock, then tried to acquire the
second. The repair made both workers acquire the locks in the same order and
release them in reverse order. It retained the worker threads and protected
increments. Simply returning `2 * rounds` would have bypassed the behavior
being tested.

These replacements still use infinite waits. Their tests checked thread
creation, completion, results, and resource behavior; they did not establish
cancellation behavior or a recovery path for every resource failure.

The other cases covered buffer and stack bounds, integer overflow before an
allocation, file and conversion failures, parsing exceptions, missing exports,
invalid handles, recursion, and double-free. Their sources and individual repair
decisions are in the appendix.

### What the tests showed

All fourteen fixture cases passed on x86 and x64: **28 function/architecture
combinations**. The final evaluation included 270 acceptance executions and 28
additional probe processes. Those probes made 10,600 measured function calls,
checking edge inputs, handle counts, memory growth, and worker-thread behavior.
A separate baseline stage had made 180 executions before the final repair tests.
The probes supplemented the tests through the installed hooks; they did not
replace them.

The Workstation test made 24 calls through the RPC path, across both the normal
heap and full page heap. The shim exported three diagnostic counters: calls,
accepted inputs, and rejected inputs. Reading those counters after each request
showed whether the new check had run and which branch it took.

| Input | Actual plaintext bytes | Declared bytes | Calls | Shim decision |
| --- | ---: | ---: | ---: | --- |
| Original valid control | 16 | 2 | 4 | Accept |
| Small trigger | 16 | 512 | 4 | Reject |
| Large trigger | 16 | 65,536 | 4 | Reject |
| Exactly fits after the header | 16 | 12 | 2 | Accept |
| Two bytes too long | 16 | 14 | 2 | Reject |
| Odd byte count | 16 | 3 | 2 | Reject |
| Empty password | 16 | 0 | 2 | Accept |
| Incomplete header | 2 | — | 2 | Reject |
| No plaintext | 0 | — | 2 | Reject |

All 24 calls completed without a timeout or a new dump. Eight were accepted and
sixteen rejected by the shim. Four installation records confirmed debugger
detach. The service kept the same PID and start time within each six-call group;
restarts between groups were deliberate.

The RPC return value told a less useful story. The wrapper
`JoinpDecryptPasswordWithKeyAES` discarded the password decoder's return status.
A malformed buffer could therefore take the shim's rejection branch while
`NetValidateName` still reported success. The counter changes were the evidence
that the guard had rejected it.

The repair prevented the tested invalid read. Fixing error propagation would
require another change farther up the call chain, with its own tests. That is a
separate question from whether the bounds check works.

### The part that still needs work

The unresolved issue in this particular hook is x64 exception unwinding. Windows
uses unwind metadata to work out where a function saved registers and how it
changed the stack. The compiler supplies that metadata for the compiled repair.
The dynamically allocated trampoline needs separate consideration.

Here, the trampoline saves `RBX` before jumping back into the original prologue.
If an exception or stack walk lands while execution is in those relocated
instructions, the original function's metadata does not automatically describe
that new address. Successful calls and ordinary returns do not test this path.
The candidate was therefore held from automatic release even though its input
checks passed. Its source-complexity score, 29 against a threshold of 30, could
not answer the unwind question.

Installation under load also needs more testing. MinHook attempts to suspend
other threads and adjusts instruction pointers at recognized instruction
boundaries while it changes the entry. The evaluation did not stress concurrent
thread creation or every possible instruction position during installation.

The fixture investigation took about 27½ minutes; the service investigation took
30 minutes 47 seconds. Compiling the service repair itself took 1.666 seconds.
Much of the elapsed time went into diagnosis, build corrections, transfers,
testing, and cleanup. The full timing breakdown and earlier failed attempts are
included below.

The source, compiled DLLs, exact inputs, dumps, decompiler replies, and test
outputs were retained on disk. The agent received function-level excerpts and
short results through MCP, rather than the entire log stream. That lets another
investigation revisit the evidence without filling its conversation with raw
trace output.

The service shim was saved as a test artifact. It was not published or submitted
to a vendor, and the VM was restored to its original state. The next question
for this candidate is whether its trampoline behaves correctly during exception
handling and stack walking. That test needs to come before treating these
successful requests as a reason to deploy it.

</details>

## Appendix: the complete repair sources

Each listing below is a separate C source file from the evaluation. Mender's
build worker adds a generated header containing the target's signature and
calling convention, then links the source with its common installer. The
fourteen fixture replacements do the work themselves. The service replacement
also calls the original function through its trampoline.

The listings use the current Mender entry-point names, including `MenderRepair`
and `MenderOriginal`. Their repair logic comes from the evaluation; the interface
names have since been updated. Historical DLL hashes identify the original test
artifacts, not a new compilation of these renamed sources. Function offsets in
the fixture notes refer to the x64 builds.

### Allocation failure

The unchecked store in `allocation_result` (RVA `0x1000`) caused the first example in the article. This replacement returns `-1` for a zero size or failed allocation and keeps the allocate/write/read/free sequence for valid requests.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(uint32_t bytes) {
    if (!bytes) return -1;
    volatile unsigned char *data = (unsigned char *)VirtualAlloc(0, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!data) return -1;
    data[0] = 42;
    int32_t result = data[0];
    if (!VirtualFree((void *)data, 0, MEM_RELEASE)) return -1;
    return result;
}
```

</details>

### A missing function export

`optional_export` (RVA `0x1080`) called the address returned by `GetProcAddress` even when lookup failed. The repair checks the name, module and address before calling it. Its function-pointer type is a zero-argument `WINAPI` function returning `DWORD`, matching the process-ID and thread-ID functions used in the tests. Finding a symbol with some other signature would still be unsafe.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(void *name) {
    if (!name) return -1;
    HMODULE module = GetModuleHandleW(L"kernel32.dll");
    if (!module) return -1;
    typedef DWORD (WINAPI *Callback)(void);
    Callback callback = (Callback)GetProcAddress(module, (const char *)name);
    if (!callback) return -1;
    return callback() > 0 ? 1 : 0;
}
```

</details>

### Reading a released page

`page_lifetime` (RVA `0x10e0`) could free its page before reading the result. The repair reads the value first and releases the page once. It ignores the early-cleanup flag because the requested cleanup must wait until the read is finished. Allocation or release failure returns `-2`.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(int32_t early, int32_t value) {
    (void)early;
    volatile int32_t *data = (int32_t *)VirtualAlloc(0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!data) return -2;
    *data = value;
    int32_t result = *data;
    if (!VirtualFree((void *)data, 0, MEM_RELEASE)) return -2;
    return result;
}
```

</details>

### A failed or empty file read

`file_byte` (RVA `0x1180`) selected either a local byte pointer or null according to the result of `ReadFile`, then dereferenced it. Both a missing file and an empty file reached the null case. The replacement checks the open, requires one byte from the read, closes the handle, and returns the unsigned byte. Failure returns `-1`; the input file is left intact.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(void *path) {
    if (!path) return -1;
    HANDLE file = CreateFileA((const char *)path, GENERIC_READ, FILE_SHARE_READ, 0,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return -1;
    unsigned char byte = 0;
    DWORD count = 0;
    BOOL okay = ReadFile(file, &byte, 1, &count, 0);
    BOOL closed = CloseHandle(file);
    if (!okay || count != 1 || !closed) return -1;
    return byte;
}
```

</details>

### Invalid UTF-8

`utf8_character` (RVA `0x1250`) read a null output pointer after `MultiByteToWideChar` failed. The repair keeps strict UTF-8 validation and the 16-element UTF-16 buffer, returning `-1` when conversion produces no valid output. On success it returns the first UTF-16 code unit. For a supplementary Unicode character, that code unit alone is not the complete character.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(void *input, int32_t bytes) {
    if (!input || bytes <= 0) return -1;
    WCHAR output[16];
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)input, bytes, output, 16);
    if (count <= 0) return -1;
    return output[0];
}
```

</details>

### A length that exceeds the available buffer

`record_sum` (RVA `0x12f0`) received both a declared length and an available length, but its loop used only the declared one. The test put four readable bytes before a `PAGE_NOACCESS` page and asked for five. The repair compares the lengths before reading, then sums the requested bytes. The 4096-byte ceiling comes from this test application’s specification and also bounds the result.

<details>
<summary>Full repair source (C)</summary>

```c
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(void *input, uint32_t declared, uint32_t available) {
    if (declared > available || available > 4096 || (declared && !input)) return -1;
    const unsigned char *data = (const unsigned char *)input;
    int32_t result = 0;
    for (uint32_t i = 0; i < declared; ++i) result += data[i];
    return result;
}
```

</details>

### A stack-buffer overwrite

`stack_label` (RVA `0x1360`) copied an unchecked length into a 16-byte stack array. A 64-byte input damaged the stack cookie and terminated with `0xc0000409`. The decompiler omitted some cookie bookkeeping, so the instructions and runtime result were needed to complete the explanation. The repair keeps the local copy but rejects null, empty or over-capacity input.

<details>
<summary>Full repair source (C)</summary>

```c
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(void *input, uint32_t length) {
    if (!input || !length || length > 16) return -1;
    const unsigned char *source = (const unsigned char *)input;
    volatile unsigned char local[16];
    for (uint32_t i = 0; i < length; ++i) local[i] = source[i];
    return local[0];
}
```

</details>

### Recursive stack exhaustion

`nested_record` (RVA `0x13c0`) used roughly `0x1048` bytes per recursive frame, including a 4096-byte local array. A depth of 10,000 ended with stack overflow, `0xc00000fd`. Each level only contributed one to the result, with no required external side effect. The replacement therefore computes `depth + 1` directly for the permitted range, 0–128, and rejects larger depths.

<details>
<summary>Full repair source (C)</summary>

```c
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(uint32_t depth) {
    if (depth > 128) return -1;
    return (int32_t)depth + 1;
}
```

</details>

### Overflow before allocation

`record_allocation` (RVA `0x14a0`) multiplied two 32-bit values before allocating memory. With count `0x40000001` and width 4, the product wrapped to 4 while the initialization loop still visited the declared records. The repair checks `count > 4096u / width` before multiplying. Once that check passes, the allocation fits the application’s 4096-byte limit. The loop and release still run.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(uint32_t count, uint32_t width) {
    if (!count || !width) return 0;
    if (count > 4096u / width) return -1;
    uint32_t bytes = count * width;
    HANDLE heap = GetProcessHeap();
    volatile unsigned char *data = (unsigned char *)HeapAlloc(heap, 0, bytes);
    if (!data) return -2;
    for (uint32_t i = 0; i < count; ++i) data[(SIZE_T)i * width] = 7;
    if (!HeapFree(heap, 0, (void *)data)) return -2;
    return (int32_t)bytes;
}
```

</details>

### An invalid event handle

`event_result` (RVA `0x1560`) represented signaled and pending states as pointers to integers. An unexpected wait result selected null, which it then read. Opening an absent event triggered that path. The replacement returns the three outcomes directly: `1` for signaled, `0` for pending and `-1` for failure. It closes every acquired event handle.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(int32_t exists, int32_t signaled) {
    HANDLE event = exists ? CreateEventW(0, TRUE, signaled != 0, 0) :
        OpenEventW(SYNCHRONIZE, FALSE, L"Local\\MenderCorpusMissingEvent-5a63f02a");
    if (!event) return -1;
    DWORD result = WaitForSingleObject(event, 0);
    if (!CloseHandle(event)) return -1;
    if (result == WAIT_OBJECT_0) return 1;
    if (result == WAIT_TIMEOUT) return 0;
    return -1;
}
```

</details>

### A worker reading freed memory

`asynchronous_lifetime` (RVA `0x16b0`) and its worker `async_reader` (`0x1660`) supplied the ownership example in the article. The replacement puts shared state on the heap, gives the worker its own reference, and reads the result after waiting for completion. Creation failures release the references already acquired. The signaled event reflects that the input value is ready before the worker starts.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
typedef struct ReadState { HANDLE ready; volatile int32_t *data; int32_t result; volatile LONG references; } ReadState;
static void release_state(ReadState *state) {
    if (InterlockedDecrement(&state->references) == 0) {
        if (state->ready) CloseHandle(state->ready);
        if (state->data) VirtualFree((void *)state->data, 0, MEM_RELEASE);
        HeapFree(GetProcessHeap(), 0, state);
    }
}
static DWORD WINAPI read_value(void *argument) {
    ReadState *state = (ReadState *)argument;
    DWORD result = 1;
    if (WaitForSingleObject(state->ready, INFINITE) == WAIT_OBJECT_0) {
        state->result = *state->data; result = 0;
    }
    release_state(state);
    return result;
}
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(int32_t early, int32_t value) {
    (void)early;
    ReadState *state = (ReadState *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*state));
    if (!state) return -2;
    state->references = 1;
    state->data = (int32_t *)VirtualAlloc(0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!state->data) { release_state(state); return -2; }
    *state->data = value;
    state->ready = CreateEventW(0, TRUE, TRUE, 0);
    if (!state->ready) { release_state(state); return -2; }
    InterlockedIncrement(&state->references);
    HANDLE thread = CreateThread(0, 0, read_value, state, 0, 0);
    if (!thread) { release_state(state); release_state(state); return -2; }
    DWORD waited = WaitForSingleObject(thread, INFINITE);
    DWORD code = 1;
    BOOL finished = waited == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code);
    int32_t result = finished && code == 0 ? state->result : -2;
    CloseHandle(thread);
    release_state(state);
    return result;
}
```

</details>

### Lock inversion

`lock_order` (RVA `0x1940`) started two workers; the worker at `0x17e0` selected its first lock using its index. A barrier ensured each held one lock before requesting the other. The replacement always takes `first` and then `second`, releases them in reverse order, and joins the threads. Reference counting keeps the locks and shared count alive while either worker owns the state.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
typedef struct LockState { CRITICAL_SECTION first, second; int32_t rounds, count; volatile LONG references; } LockState;
static void release_state(LockState *state) {
    if (InterlockedDecrement(&state->references) == 0) {
        DeleteCriticalSection(&state->second); DeleteCriticalSection(&state->first);
        HeapFree(GetProcessHeap(), 0, state);
    }
}
static DWORD WINAPI count_records(void *argument) {
    LockState *state = (LockState *)argument;
    for (int32_t i = 0; i < state->rounds; ++i) {
        EnterCriticalSection(&state->first);
        EnterCriticalSection(&state->second);
        ++state->count;
        LeaveCriticalSection(&state->second);
        LeaveCriticalSection(&state->first);
    }
    release_state(state);
    return 0;
}
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(int32_t opposite, int32_t rounds) {
    (void)opposite;
    if (rounds < 1 || rounds > 100) return -2;
    LockState *state = (LockState *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*state));
    if (!state) return -2;
    state->rounds = rounds; state->references = 1;
    if (!InitializeCriticalSectionEx(&state->first, 0, 0)) { HeapFree(GetProcessHeap(), 0, state); return -2; }
    if (!InitializeCriticalSectionEx(&state->second, 0, 0)) {
        DeleteCriticalSection(&state->first); HeapFree(GetProcessHeap(), 0, state); return -2;
    }
    InterlockedIncrement(&state->references);
    HANDLE first = CreateThread(0, 0, count_records, state, 0, 0);
    if (!first) { release_state(state); release_state(state); return -2; }
    InterlockedIncrement(&state->references);
    HANDLE second = CreateThread(0, 0, count_records, state, 0, 0);
    if (!second) release_state(state);
    BOOL okay = first != 0 && second != 0;
    if (first) { if (WaitForSingleObject(first, INFINITE) != WAIT_OBJECT_0) okay = FALSE; CloseHandle(first); }
    if (second) { if (WaitForSingleObject(second, INFINITE) != WAIT_OBJECT_0) okay = FALSE; CloseHandle(second); }
    int32_t result = okay ? state->count : -2;
    release_state(state);
    return result;
}
```

</details>

### An uncaught parsing exception

`numeric_setting` (RVA `0x1b20`) constructed a C++ string and called a parser at `0x3030`. That helper contained the invalid-input and out-of-range exception paths. With no handler, the test process terminated through runtime fast-fail. The replacement parses a complete signed decimal string and checks the limit before each multiplication. It permits `INT32_MIN` by doing negation in a wider type. The specified `-1` error result overlaps the valid value minus one; the test interface retains that ambiguity.

<details>
<summary>Full repair source (C)</summary>

```c
#include <stdint.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(void *input) {
    const unsigned char *text = (const unsigned char *)input;
    if (!text || !*text) return -1;
    int negative = 0;
    if (*text == '-' || *text == '+') { negative = *text == '-'; ++text; }
    if (!*text) return -1;
    uint32_t limit = negative ? 2147483648u : 2147483647u;
    uint32_t value = 0;
    while (*text) {
        if (*text < '0' || *text > '9') return -1;
        uint32_t digit = *text - '0';
        if (value > (limit - digit) / 10u) return -1;
        value = value * 10u + digit; ++text;
    }
    return negative ? (int32_t)(-(int64_t)value) : (int32_t)value;
}
```

</details>

### A second free of the same block

`heap_release` (RVA `0x1b90`) used a private heap, freed a block, and optionally freed it again. The reproduced failure was heap-corruption termination, `0xc0000374`. The repair retains heap creation, initialization, one release and heap destruction. The duplicate-cleanup flag no longer causes a second free.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
#include <string.h>
int MenderPatchPrepare(void) { return 1; }
int32_t MENDER_TARGET_CALL MenderRepair(int32_t duplicate, uint32_t bytes) {
    (void)duplicate;
    HeapSetInformation(0, HeapEnableTerminationOnCorruption, 0, 0);
    HANDLE heap = HeapCreate(0, 0, 0);
    if (!heap) return -2;
    void *data = HeapAlloc(heap, 0, bytes);
    if (!data) { HeapDestroy(heap); return -2; }
    memset(data, 0x41, bytes);
    BOOL released = HeapFree(heap, 0, data);
    BOOL destroyed = HeapDestroy(heap);
    return released && destroyed ? (int32_t)bytes : -2;
}
```

</details>

### The Workstation Service guard

This is the full service shim, including its return-address filter and diagnostic counters. Preparation records the return site at `wkssvc + 0x3077b`. The wrapper calls the original data decoder, leaves failed calls and other callers alone, then validates the selected caller’s plaintext buffer. It relies on the two output addresses being valid for that internal call. The original password decoder owns and frees the allocation on error.

<details>
<summary>Full repair source (C)</summary>

```c
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)

// Diagnostic counters, read after each completed RPC: calls, accepted, rejected.
__declspec(dllexport) volatile LONG MenderRepairCounters[3];
static uintptr_t password_return;

int MenderPatchPrepare(void) {
    HMODULE module = GetModuleHandleW(L"wkssvc.dll");
    if (!module) return 0;
    password_return = (uintptr_t)module + 0x3077b;
    return 1;
}

// Exact Win64 ABI from the call site and callee: the fourth register argument
// is unused by this build, and is forwarded unchanged as a full-width value.
int32_t MENDER_TARGET_CALL MenderRepair(
    void *cipher, uint32_t cipher_size, void *iv, uint64_t fourth,
    void *key, uint32_t key_size, void *plaintext_output, void *size_output) {
    uintptr_t caller = (uintptr_t)_ReturnAddress();
    int32_t status = MenderOriginal(cipher, cipher_size, iv, fourth,
                                     key, key_size, plaintext_output, size_output);
    if (caller != password_return || status < 0) return status;
    InterlockedIncrement(&MenderRepairCounters[0]);
    unsigned char *plain = *(unsigned char **)plaintext_output;
    uint32_t available = *(uint32_t *)size_output;
    uint32_t declared = 0;
    if (plain && available >= sizeof(declared)) {
        memcpy(&declared, plain, sizeof(declared));
        if (!(declared & 1) && declared <= available - sizeof(declared)) {
            InterlockedIncrement(&MenderRepairCounters[1]);
            return status;
        }
    }
    // The original password decoder owns this allocation and frees it on error.
    // Its negative-status branch executes before reading the declared length.
    InterlockedIncrement(&MenderRepairCounters[2]);
    return (int32_t)0xc000000dUL;
}
```

</details>


## Appendix: build details and test records

The service repair was compiled with MSVC `14.44.35207` and Windows SDK
`10.0.26100.0`. Its generated header declared this interface:

```c
#include <stdint.h>
#define MENDER_TARGET_CALL __cdecl  /* Windows x64 calling convention */
typedef int32_t (MENDER_TARGET_CALL *MenderTargetFunction)(
    void *, uint32_t, void *, uint64_t,
    void *, uint32_t, void *, void *);
extern MenderTargetFunction MenderOriginal;
int32_t MENDER_TARGET_CALL MenderRepair(
    void *, uint32_t, void *, uint64_t,
    void *, uint32_t, void *, void *);
int MenderPatchPrepare(void);
```

The build request selected `wkssvc.dll`, x64, RVA `0x302a4`, with the original
entry prefix `48895c24205556574154415541564157`. That 16-byte prefix identifies
the installation site. The entry jump overwrites five bytes in this case.

| Artifact | SHA-256 |
| --- | --- |
| Original `wkssvc.dll` | `1160cee8c565452a35024b977b8facdbe0d443282cf81bbf65130d9c5c4db628` |
| Compiled service repair DLL | `e4129aaecea0fd0e9b06aa87f8fe0fb312ad4443f902775a1b69ac44d1216a0c` |

Disassembly of the compiled repair showed the expected order: call the original,
check the selected return address and original status, require at least four
bytes, read the declared length, check evenness, compare it against the remaining
capacity, and return `0xc000000d` on rejection. The installer checks both the
module's file identity and the normalized entry bytes; a file hash alone does
not establish that every byte of the loaded image is unchanged.

The original service reproduction results were:

| Declared length / plaintext size | Heap | Attempts | Result |
| --- | --- | ---: | --- |
| 2 / 16 | Normal | 1 | Control succeeded; service survived |
| 512 / 16 | Normal | 1 | Service survived |
| 65,536 / 16 | Normal | 2 | Expected crash did not reproduce |
| 2 / 16 | Full page heap | 1 | Control succeeded; service survived |
| 512 / 16 | Full page heap | 2 | Service stopped with matching access violations |

The two full dumps were approximately 43.9 MB each. Both had exception code
`0xc0000005` and `NtGlobalFlag=0x02000000`, confirming page heap in the target.
The client DLL, `wkscli.dll`, was version `10.0.26100.7019`. The lab client ran as
administrator and used the local RPC path. Remote or standard-user reachability
was not measured. The supplied report associates the issue with
[CVE-2026-139913 / TALOS-2026-2561](https://eu.talosintelligence.com/vulnerability_reports/TALOS-2026-2561).
The advisory describes possible disclosure; this evaluation measured the invalid
read and service termination. It did not compare a Microsoft-patched build.

| Measured operation | Fixture evaluation | Service evaluation |
| --- | ---: | ---: |
| Entire recorded run | About 27 min 30 sec | 30 min 47 sec |
| Baseline execution | 16.986 sec | 33.944 sec |
| Main decompiler MCP requests | 0.539 sec | 0.254 sec |
| Additional parser inspection | 0.069 sec | — |
| Compilation | 140.970 sec across all attempts | 1.666 sec |
| Final acceptance execution | 55.835 sec | 155.013 sec |
| Additional fixture probes | 1.622 sec | — |

The operation times do not add up to the full elapsed time. They exclude much of
the analysis, authoring, setup, transfers, and cleanup. In particular, an MCP
response time is not the time it took to understand the code or write the repair.

The first fixture builds failed over generated C export/declaration linkage;
x86 then exposed export-name decoration problems. After those fixes came the
loaded-entry relocation failure described above. Across retries, the fixture run
recorded 127 builds, 819 acceptance executions, 85 supplemental processes, and
32,200 measured function calls. The 28/28 result belongs to the final pass.
The service run also had setup and cleanup failures, including checkpoint timing
and an unsupported Hyper-V command parameter. Those were recorded separately
from crashes and repair results.

The offline verifier checked the saved source and binary identities, outputs,
and installation records. Deliberate changes to fixture DLL bytes, console
output, and detach receipts were rejected. For the service, verification also
checked dump attribution, counter changes, process continuity, and VM restoration.

## Files and further reading

The implementation files below are part of the source checkout. The original
experiment binaries and raw logs remain in a separate local archive.

- Fixture implementation: [tests/windows_crash_corpus.cpp](../tests/windows_crash_corpus.cpp)
- Fixture contracts: [tests/crash_corpus.py](../tests/crash_corpus.py)
- Fixture evaluation: [docs/repair-evaluation.md](repair-evaluation.md)
- Service evaluation: [docs/wkst-repair-evaluation.md](wkst-repair-evaluation.md)
- Native installer: [controller/inline_runtime.c](../controller/inline_runtime.c)
- Signature generation: [controller/abi.py](../controller/abi.py)
- Windows compiler worker: [controller/windows_build.py](../controller/windows_build.py)
- Startup debugger: [host/startup.cpp](../host/startup.cpp)
- Trampoline implementation: [vendor/minhook-1.3.4/src/trampoline.c](../vendor/minhook-1.3.4/src/trampoline.c)

Microsoft documents the [Windows x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170),
[x64 unwind metadata](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170),
and the x86 [`__cdecl`](https://learn.microsoft.com/en-us/cpp/cpp/cdecl?view=msvc-170)
and [`__stdcall`](https://learn.microsoft.com/en-us/cpp/cpp/stdcall?view=msvc-170)
conventions.
