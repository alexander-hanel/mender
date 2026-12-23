# Native Windows repair builds

Windows is the default backend for generated repair DLLs. The controller sends a
bounded request containing C source, the target architecture and ABI, and hashes
of the shared runtime and MinHook sources. The Windows worker compiles and links
with its configured native MSVC or clang-cl toolchain and installed Windows SDK.
The compiler does not receive the incident dump, model credentials or signing key.

The controller checks the returned request hash, source hash, DLL hash, PE machine
and DLL flag. Each saved candidate includes `build-receipt.json` with compiler and
linker hashes, SDK/MSVC versions, runtime/support identity and isolation mode.
Vendor bundles include that receipt. Compilation does not establish correctness:
the existing independent Windows acceptance suite and publication gates still run.

## Provisioning

Install Visual Studio C++ Build Tools (x86/x64 compiler and CRT) and a Windows SDK.
Repair DLLs use the same native Windows toolchain as the debugger and runners.

Copy this checkout's worker files and MinHook sources to the dedicated Windows
worker, then run from PowerShell under the account that will execute build jobs:

```powershell
.\tools\provision_windows_builder.ps1 -Config .\worker.json
```

The script builds the compiler runner, normal process runner and startup launcher
natively, then writes the selected toolchain paths, versions and isolation mode.
Pass `-MsvcVersion` and `-SdkVersion` to select installed versions explicitly. The
configuration contains x64 and x86 compiler paths. The timed corpus evaluation
covers both architectures with explicit scalar/pointer ABI contracts (x86 cdecl).
Use `mender-startup.exe` for x64 and `mender-startup-ia32.exe` for x86;
provisioning builds both launchers. This does not enable automatic x86 release or
validate every supported calling convention.
`clang-cl` can be configured using `family: "clang-cl"`, its
compiler/linker paths and the same MSVC/SDK include and library directories.
The repair worker has been tested with MSVC 14.44.35207 and SDK 10.0.26100.0;
its clang-cl configuration has not yet been exercised end to end.

A standalone Windows worker command is:

```powershell
python -m controller.windows_build --config worker.json --request request.json --output result
```

`tools/windows_build_entry.py` supplies the same entry point for embedded Python
installations whose import path excludes the working directory. The worker uses
only Python's standard library plus the local ABI/build helpers. The native runner
implements the Windows process boundary; Python orchestrates the build steps.

## Controller configuration

A controller running on the Windows worker can pass the generated configuration
directly to `--build-config`. For a separate controller, configure an argument
array that transfers `{request}` to the Windows worker and returns `result.json`
and, on success, `shim.dll` under `{output}`. No shell command is generated from
model source. The worker CLI writes a failure receipt for ordinary compile errors;
a transport failure or timeout remains a separate error.

For a separate Hyper-V worker, copy `controller/windows-build.example.json` to
`windows-build.json` and configure the variables in the [lab guide](lab-vm.md).
Run from the checkout:

```bash
mender-controller-mcp --root state \
  --signing-key state/patch-signing.key \
  --build-config windows-build.json
```

Provision your signing key separately before publication. The transport uses
`tools/build_on_hyperv.sh`, which is included in this repository. It requires an
explicit host, VM and credential location and transfers only source requests.
It does not change broker settings or start a stopped VM. Other deployments can
implement the same request/result protocol using their worker service.

The model configuration selects `build_backend: "windows"` and `build_config`.
Linux cross compilation remains available through explicit `--build-backend linux`
or the equivalent model setting. There is no silent fallback from a failing
Windows build to a different compiler.

## Isolation and limits

The default mode is `windows-job-vm`: the dedicated Windows VM separates builds
from the controller, and both the VM and compiler can use normal networking.
A Windows job contains the compiler and its children,
limits committed memory to 2 GiB, active processes to eight and CPU time to sixty
seconds per step. Build steps have a wall-clock timeout; the worker limits the
whole build to 120 seconds and monitors its workspace size. Closing the runner's
job handle terminates remaining descendants.

The compiler receives a small explicit environment and inherits only its three
standard stream handles. Job limits do not restrict filesystem access or the
compiler account's permissions. Keep this VM dedicated to building: the request
contains source and ABI data, while incident dumps, signing keys and model
credentials stay on the controller. Console capture is bounded. Builds are
serialized per worker and temporary compilation workspaces are removed after
completion. The lab transport retains submission artifacts for diagnosis; it is
not a shared multi-tenant service. VM storage quotas and normal patching remain
part of operating the worker.

An optional `-Isolation windows-appcontainer-job` provisioning mode additionally
uses an AppContainer without network capabilities and grants access to the
toolchain and build workspace. Its standalone access probe passes, but MSVC fails
to initialize under that mode in the tested PowerShell Direct environment
(`0xC0000142`). It is experimental, not the default. Set the same `isolation` in
the controller transport configuration when explicitly using it; a mismatched
receipt is rejected. There is no automatic switch between isolation modes.

The AppContainer setup follows the Windows [process creation contract](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer).
Resource limits use [Windows job objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).
The offline API reference used during implementation was WinAPIDB's
`sdk/userenv/nf-userenv-createappcontainerprofile.md` and
`sdk/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute.md`.

`tests/run_windows_build_hyperv.sh` provisions the native host tools and worker,
checks compiler job limits and descendant termination on timeout, then runs a
Windows-built repair against the unchanged division executable. It also checks
failed-build diagnostics, stale DLL removal and temporary workspace cleanup.
The optional AppContainer has a separate standalone access probe; that probe is
not evidence that MSVC works in that mode.

An earlier model trial generated replacement C from
the retained Zword evidence, built it using the native Windows worker, passed
independent Windows acceptance and published on its first attempt. The original
application source and acceptance cases were withheld from the model. This
validates the division reference, not general repair of arbitrary bugs.

## Corpus repair evaluation

See the [timed evaluation](repair-evaluation.md) for actual Zword MCP calls,
run-time authored C, Windows compilation and independent validation across the
14-class corpus. The worker owns repair exports; generated C uses the supplied
ABI declaration without redeclaring it with incompatible export attributes.
The x86 bootstrap has an undecorated export alias for its stdcall implementation.
The installer reads the preferred image base from the verified file and accounts
for loader relocations before comparing entry bytes. It does not mask or ignore
those bytes. Unsupported or malformed relocation data rejects installation.

Failure receipts include `bootstrap_status`: `0x80000000 | stage` identifies
installer stages 10 (module/already installed), 11 (file identity), 12 (target/entry),
13 (prepare), 14 (MinHook initialize), 15 (create hook), and 16 (enable hook).
A zero status can indicate failure before installation, including failure to retain the loaded modules.
