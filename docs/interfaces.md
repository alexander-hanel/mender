# Mender interfaces

Mender 0.2 uses one set of names across its controller, host, generated source,
and native loaders. Upgrade those components together and rebuild repair DLLs
when their native interface changes. An already compiled DLL is bound to the
export names and target identity recorded when it was built.

## Commands

| Command | Purpose |
| --- | --- |
| `mender-mcp` | Repair workflow over MCP stdio |
| `mender-controller-mcp` | Alternative entry point to the same MCP server |
| `mender-controller` | HTTP service, publication, activation, and report export |
| `mender-dispatcher` | Queue and retry incident analysis jobs |
| `mender-model-agent` | Model-driven Zword MCP analysis, generated C, independent validation and release |
| `mender-windows-build` | Windows native compilation worker |

The Python library exports `mender.IncidentWork`. The MCP server returns bounded
JSON results; its state and raw evidence live under the configured controller root.

`get_investigation(incident_id, run_id="")` returns the inferred target/signature,
confidence, evidence references and experimental candidate status. Large fields
may be listed in `paged_fields` instead of repeated in the summary.
`read_investigation_artifact(incident_id, artifact_id="report", offset=0, run_id="")`
pages the complete report, `index` of available evidence, or a discovery result
such as `evidence-0001`. Evidence IDs use at least four digits and can grow during
long investigations. The index remains available for incomplete investigations. Use the returned
run ID for subsequent pages; offsets count UTF-8 bytes. Each response is bounded
to the MCP reply budget. Candidate source and build results use the existing
candidate inspection tools.

## Generated native code

The ABI (application binary interface) specifies argument types, calling
convention, return type, and the target binary/function identity. The generated
header declares `MenderRepair`, `MenderPatchPrepare`, and `MenderOriginal`, using
`MENDER_TARGET_CALL` for the selected calling convention.

`MenderPatchBootstrap` installs a repair after the loader returns. The runtime
also exports `MenderPatchInstallV2` and `MenderPatchRemoveV2`; startup repairs
retain their modules for the process lifetime and reject live removal. See the
[inline design](inline-patch-design.md) for the full behavior.

## Host protocol and state

Enrolled requests identify their host with `X-Mender-Host`. Validation receipts
bind the executable and patch hashes together with `runner_sha256` and
`startup_launcher_sha256`. These identify the tools that executed the tests.

The default host state directory is `C:\ProgramData\Mender`, the collector task
is `MenderCollector`, and the default compiler state directory is
`C:\ProgramData\MenderBuild`. Cooperative applications can use the
`mender-shim-v1` contract and `MENDER_SHIM_PATH`; ordinary applications use the
native startup launcher instead.
