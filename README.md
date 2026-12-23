# Mender

Mender investigates Windows application crashes and builds native runtime
repairs. A host agent collects evidence, an AI agent examines the binary, and a
Windows worker compiles the proposed C correction into a DLL. A native debugger
loads the DLL on a later application launch, installs an inline hook, detaches,
and lets the application continue.

**This is a research prototype.** The application does not need to cooperate with
the repair, but the replacement must match its exact binary and calling
convention. Independent, application-specific acceptance tests are required
before release. Capturing a crash does not mean the already crashed process can
be recovered and resumed.

```mermaid
flowchart LR
    A[Windows crash] --> B[WER or AeDebug capture]
    B --> C[Agent inspects dump and binary]
    C --> D[Generate C and compile on Windows]
    D --> E[Independent acceptance tests]
    E --> F[Signed repair publication]
    F --> G[Install on next launch and detach]
```

## Demo 
https://github.com/user-attachments/assets/5f605c3b-f565-42c5-9d99-dc11b1f7ed3f

**[Download the themed demonstration — 4:39, 1080p](docs/media/mender-demo.mp4).** Fresh crash
capture, [Zword](https://github.com/sai2fast/zword) decompilation, newly written C, Windows compilation, inline hook
installation, and six regression checks. The video is silent. Its
[technical notes and measured results](docs/demo.md) explain what was tested.
The download uses the journal theme; the hosted preview above is the earlier edit.

The [technical case study](docs/showcase.html) documents the procedure, recorded
observations, buffer checks and hook implementation. It is a standalone HTML
document with interactive figures and source excerpts, and can be read offline.

## What is included

- Native Windows crash capture, process runners and startup debugger, with x64
  and x86 build targets.
- Inline hooks and trampolines using the included MinHook 1.3.4 sources.
- A Python library and MCP server for incident inspection, analysis, compilation,
  validation and publication.
- A model driver that can call Zword MCP, infer a repair target and function
  signature, and propose C from the evidence.
- A controller, host installer, enrollment, signed patch delivery and rollback
  selection for future launches.
- Controlled crash fixtures, Windows integration scripts and technical reports.

Python handles orchestration. Crash capture, the debugger, installed hooks and
repairs run as native Windows code. An installed hook does not contact the model.

## Requirements

| Task | Requirements |
| --- | --- |
| Controller, Python API and MCP | Python 3.11 or newer; dependencies installed by `pip` |
| Native tools and repair compilation | Windows, MSVC C++ Build Tools with x86/x64 support, and a Windows SDK |
| Alternative native build | CMake 3.20+ on Windows, or MinGW cross-compilers on Linux |
| Automated binary investigation | A compatible `zword-mcp` executable and a model endpoint supporting OpenAI-style tool calls |
| Optional Hyper-V integration tests | A dedicated Windows VM, PowerShell Direct, an SSH-accessible Hyper-V host and explicit lab configuration |

The repository contains the Mender source, fixtures, MinHook source, documentation
and demo media. Python packages and platform toolchains are installed separately.
Zword is optional and is not bundled; the MCP bridge was tested with Zword 0.2.3.
See [analysis-tool configuration](docs/zword-analysis.md). An interactive agent can
also use its own debugger or decompiler alongside Mender.

## Install and run the tests

Run these commands from the checkout. On Windows:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v
```

On Linux or macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m unittest discover -s tests -p 'test_*.py' -v
```

The Python suite uses local fixtures and simulated model/MCP responses. It does
not contact a lab host or a real model. Optional compilation checks run when
MinGW is available; the live Zword test requires `MENDER_ZWORD_MCP` explicitly.
The [lab guide](docs/lab-vm.md) covers Windows integration tests separately.

## Build the Windows components

With MSVC and a Windows SDK installed, run:

```powershell
.\tools\provision_windows_builder.ps1 -Config .\worker.json
```

The script locates Visual Studio Build Tools through `vswhere`. For a custom
installation, pass `-BuildTools` and, if needed, `-SdkRoot`, `-MsvcVersion` and
`-SdkVersion`. It creates these executables in `build`:

- `mender-startup.exe` and `mender-startup-ia32.exe`
- `mender-postmortem.exe` and `mender-postmortem-ia32.exe`
- `mender-runner.exe` and `mender-build-runner.exe`

`worker.json` records the compiler paths on **your** machine and is ignored by
Git. The [Windows build guide](docs/windows-build-worker.md) explains local and
remote compiler workers.

CMake provides an alternative native build and native tests:

```powershell
cmake -S . -B build/native -A x64
cmake --build build/native --config Release
ctest --test-dir build/native -C Release --output-on-failure
```

Use a separate directory with `-A Win32` for x86. CMake does not create the Python
worker configuration. Linux cross-compilation is available through
`make host-tools`; set `MINGW_CXX` and `MINGW_CXX_X86` for compiler overrides.

## Connect an agent

After activating the virtual environment, start the MCP server from the checkout:

```bash
mender-mcp --root state --token REPLACE_WITH_A_LOCAL_DEVELOPMENT_SECRET --build-config worker.json
```

This command is for a controller running on the Windows compiler machine. For a
remote worker, copy `controller/windows-build.example.json` to
`windows-build.json`, configure the [Hyper-V transport](docs/lab-vm.md), and pass
that file instead. Commands in the example configurations are relative to the
checkout; run the controller there or replace them with your configured paths.

A client that launches commands on `PATH` can use:

```json
{
  "mcpServers": {
    "mender": {
      "command": "mender-mcp",
      "args": [
        "--root", "state",
        "--token", "REPLACE_WITH_A_LOCAL_DEVELOPMENT_SECRET",
        "--build-config", "worker.json"
      ]
    }
  }
}
```

The client must inherit the activated environment and use the checkout as its
working directory. Otherwise, configure its executable and state/configuration
paths explicitly. Keep the real secret in your private client configuration.
Production controller enrollment uses the signing and TLS configuration described
in the [host workflow](docs/host-workflow.md).

The same operations are available from Python:

```python
from mender import IncidentWork

work = IncidentWork("state", token=None, compiler="clang-cl",
                    build_config="worker.json")
print(work.list_incidents(limit=5))
```

`mender-controller-mcp` is another entry point for the same MCP server.
`mender-controller`, `mender-dispatcher`, `mender-model-agent` and
`mender-windows-build` each provide `--help`.

For automatic investigation, copy `controller/model.example.json` to `model.json`
and configure the endpoint, model, analysis tools, build worker and validator.
The included validator is a **lab adapter for enrolled acceptance contracts**;
unfamiliar applications need their own acceptance criteria. The
[agent guide](agents/mender.md) and [Zword prompt documentation](docs/zword-analysis.md)
cover the full workflow. Analysis has no default deadline or tool-call quota;
large responses stay on disk and are read in bounded pages.

## How the repair works

The target record binds a module hash, function RVA and expected entry bytes to
an explicit application binary interface (ABI): the argument types, calling
convention and return type. Mender generates a matching declaration for
`MenderRepair`, then compiles the agent's C with the native installer and MinHook.

On startup, the debugger holds the application's main thread at its PE entry,
loads the DLL, and calls `MenderPatchBootstrap` outside `DllMain`. MinHook replaces
the selected function entry with a branch to the repair. An x64 relay can reach
a distant DLL; a trampoline preserves the displaced instructions and a route
back to the original function. Once installation succeeds, the debugger detaches.
The DLL remains loaded for that process lifetime.

A wrapper can call the original through the trampoline; a full replacement need
not. Trampoline exception unwinding requires review before automatic release.
[Technical implementation notes](docs/runtime-repair-technical-report.md) include
assembly, complete historical repair sources and Mermaid diagrams, with a
[self-contained HTML version](docs/runtime-repair-technical-report.html).

## Deploy a host

Package the built executables with the included installer and host scripts:

```powershell
.\host\package.ps1 -Runner .\build\mender-runner.exe `
  -StartupLauncher .\build\mender-startup.exe -Output .\mender-host.zip
```

Configure `host/host.production.example.json` for the enrolled applications,
controller, credentials, certificates and acceptance contracts. Use the matching
x86 launcher for an x86 target. The installer runs elevated, registers the
collector, and restores enrollment on uninstall. To collect evidence before WER
finishes, include both postmortem executables and use `-EnablePostmortem`.

See [host installation and launch integration](docs/host-workflow.md) and
[AeDebug capture with WER handoff](docs/postmortem-capture.md). Crash enrollment
alone does not intercept every subsequent launch.

## Evidence and current limits

The [demo notes](docs/demo.md) describe the new Workstation Service experiment:
three valid and three malformed requests, one surviving patched service process,
and no additional dump. It is a local guard for the tested path, not a claim that
every RPC operation is repaired.

The [controlled corpus evaluation](docs/repair-evaluation.md) covered fourteen
crash classes on x86 and x64 with known interfaces and behavior. A separate
[unfamiliar-binary experiment](docs/unknown-binary-investigation.md) validated only
**one of three** cases when source and acceptance expectations were withheld.
These experiments measure different things.

TLS callbacks and DLL initialization can fail before a startup hook is installed.
Signature inference, intended behavior, concurrency, process mitigations and
unwinding still require application-specific work. JIT-generated and unpacked
code are outside scope. See the [new-binary review](docs/new-binary-review.md),
[deployment status](docs/host-deployment-review.md),
[native/protocol interfaces](docs/interfaces.md), and
[timestamped lifecycle events](docs/lifecycle-events.md).

## Source distribution and licensing

Run `python tools/check_source.py` to check public files and documentation links.
Run `python tools/package_source.py` to create `dist/mender-source.zip`, containing
source, fixtures, documentation, MinHook and the video. Builds, credentials,
private configuration and crash evidence are excluded.

Mender is **unlicensed for now**. MinHook retains its own included license. See
[NOTICE.md](NOTICE.md).
