# Generated inline repairs

The startup launcher in `host/startup.cpp` patches an unchanged executable. It
creates a debugged child, stops its primary thread at the PE entry point, loads
the generated repair DLL, calls `MenderPatchBootstrap` outside `DllMain`, detaches
the debugger and resumes the child. The application needs no Mender imports,
loader code or exported state adapter. Deployment must route that application's
launch through `host/launch.ps1`; this is not a system-wide launch interceptor.

The installed function entry jumps to the compiled `MenderRepair` body. MinHook
also constructs a trampoline containing displaced original instructions and a
jump back into the original function. Repair logic is C compiled for that incident,
not a table of preselected replacement bytes. Jump encodings and instruction
relocations are calculated at installation time for the actual mapped addresses.

The automatic release path currently requires a full replacement function body.
Calling the original trampoline is available for manual experiments, but defers
automatic publication: the generated trampoline does not yet have registered x64
unwind metadata. A compiled replacement has its compiler-generated DLL metadata.
The earlier cooperative `division_inline_hook.c` example remains an experiment;
it is not the deployment startup requirement.

## From evidence to machine code

1. Collect the dump, exact executable and available dependency DLLs. Use debugger
   context, native instructions, callers and decompiler output to identify a
   function and its required behavior. Decompiled types are inferred evidence.
2. Use `inspect_target` to obtain the module hash, RVA and original entry bytes.
   `list_modules` pages through available DLL evidence; pass `module_sha256` to
   inspect one. Record the ABI, correction and uncertainty with `record_analysis`.
3. Submit complete C source defining `int MenderPatchPrepare(void)` and a typed
   `MenderRepair`. Preparation returns **1 for success, 0 for failure**. A pure
   replacement can simply return 1. Do not run patch installation from `DllMain`.
4. `build_shim(mode="inline")` generates the ABI header and compiles the candidate,
   shared runtime and MinHook. The runtime is a separate compilation unit. The default
   [Windows worker](windows-build-worker.md) uses native MSVC/Windows SDK tooling
   in a dedicated VM with Windows job limits. Each candidate retains toolchain
   identities. Linux cross compilation remains an explicit fallback. Runtime
   validation executes on Windows.
5. The Windows validation host runs the independent acceptance contract. The
   controller rechecks the observed exits, timeouts, stdout and output-file
   hashes, the contract identity, ABI agreement and complexity policy before
   publication. Source, ABI, analysis, DLL and validation records are retained by
   candidate hash for subsequent attempts and vendor reporting.

## Calling conventions and identity

The ABI record requires architecture, calling convention, return and argument
types, module name/hash, original entry prefix, symbol or RVA, and `variadic=false`.
The generated prototype makes a conflicting replacement signature a compile error.
An independently provisioned contract must agree with that prototype; agreement
is not proof that either record correctly describes the machine code.

`intel64` accepts `win64`. `ia32` supports code generation for `cdecl`, `stdcall`,
`fastcall` and `thiscall`, but automatic publication still requires manual review
for x86 under the current policy. The driver selects the compiler from the ABI;
the Windows linker uses convention-specific x86 export names. Scalar integers,
pointers, float and double are supported. Aggregate
returns, vector types and variadic functions require additional ABI work. Pointer
layout, ownership, global state and side effects still require evidence and tests.

For x86 `thiscall`, MSVC cannot compile the method convention directly as C.
Mender generates a small `fastcall` entry that receives `this` in ECX and reserves
EDX, keeping the explicit arguments on the stack. That entry calls the generated
C body through a `cdecl` prototype. Both the hook destination and exported
`MenderRepair` address use the adapter. The original trampoline is opaque for this
case; invoking it needs a separate reverse adapter and is not exposed as a callable
C pointer. This does not infer C++ object layout, adjustor thunks or ownership.

The startup launcher locks and hashes the executable and repair DLL before launch.
The runtime searches loaded modules by Unicode name and exact file hash, takes a
reference to the selected module, and keeps its file open against writes and
deletion. Identical matching modules at two bases are rejected as ambiguous.
It checks executable memory and original entry bytes before enabling the hook.
Matching disk metadata and a short entry prefix still cannot prove that the rest
of a mapped function was not modified or unpacked after loading.

## Lifetime and limits

Startup repairs retain their DLL and target module for the process lifetime and
refuse live removal. This avoids freeing code while another thread may execute it.
Rollback selects a previous repair for a later process launch. The legacy removal
export is only suitable when the caller independently establishes quiescence.

TLS callbacks and DLL initialization run before the executable entry breakpoint;
this path cannot fix a crash that already occurs there. Dynamic-code restrictions,
protected processes, unsupported architecture and target mismatches fail the
installation. Complex ownership, concurrency and exception changes defer under
`repair-policy.json`. That source heuristic is triage, not a semantic proof or a
malicious-code sandbox. Candidate execution belongs in a disposable validation VM.

Some functions are too short for an inline branch and have no usable hotpatch
padding. MinHook rejects those sites. Failure receipts now include
`bootstrap_stage` and `hook_status`, preserving its exact status instead of hiding
every hook-creation failure behind one generic code. A different patch site needs
fresh analysis and validation; the installer does not overwrite adjacent functions.

`tests/run_startup_hyperv.sh` checks an unchanged executable, independent acceptance,
wrong build rejection and rejection of an incorrect replacement. `tests/run_host_hyperv.sh`
checks WER collection, package install/upgrade, signed publication, startup detach,
offline launches and uninstall. `tests/run_service_hyperv.sh` checks readiness and
exit monitoring for a long-running process. These tests do not establish that
arbitrary unknown programs can be repaired correctly or that lost state can be
recovered after process termination.
