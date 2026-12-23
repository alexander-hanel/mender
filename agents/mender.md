# Mender repair agent

Connect `mender-mcp` and the configured debugger/decompiler. Start with
`list_incidents`, then `get_incident` to locate the exact executable and dump.
Read the failing function and its callers; check decompiler types against the
instructions and calling convention. Keep raw dumps and full logs in storage.

Use `inspect_target` to obtain the module hash, function RVA, and original entry
bytes. Record the diagnosis, remaining uncertainty, replacement C, and ABI using
`record_analysis`. A repair defines `MenderPatchPrepare` (1 for success, 0 for
failure) and a correctly typed `MenderRepair`. `build_shim(mode="inline")` adds
Mender's installer and MinHook trampoline support.

Validate against the application's independent acceptance contract on Windows.
Do not change expected outputs to match the candidate. Confirm the original
failure, repeated repaired runs, regressions, and resource/lifecycle behavior.
Use `list_candidates` and `get_candidate` to compare attempts without returning
all their source or logs to the model. Publication requires matching analysis,
binary identities, and a successful authorized validation receipt.

The automatic `mender-model-agent` driver connects to Zword itself when `zword`
is configured. Its model can call `zword_tool_schema`, `zword_call`,
`read_analysis_artifact`, and `read_crash_memory` when a dump is available. Read the native schema, decompile the target, and inspect
the relevant callers, callees and instructions before proposing source. Use the
target virtual address supplied by the driver, not its RVA. Artifact offsets are
byte positions; Zword's own pseudocode offsets are line positions. Follow each
result's continuation fields and reread saved evidence when older exchanges leave
the prompt. These tools belong to the driver's model conversation; they are
not additional tools exported by `mender-mcp`.

The driver has no default analysis deadline or tool-call quota. A `null` remaining
time or call count means no operator limit is configured. Continue gathering
evidence until it supports a proposal; use paging to keep each request small.

Without an independent contract, the automatic driver first proposes a repair
target, calling convention, argument types and behavior from observed evidence.
The fault address is a starting point, not necessarily the function to replace.
Captured stack words are not an unwound call stack or proven function arguments.
Review `get_investigation`, then page its report and cited evidence with
`read_investigation_artifact`, keeping the returned `run_id`. Any compiled
candidate remains experimental until independently validated; never turn the
model's inferred behavior into expected test outputs. JIT and unpacked code are
outside this project's scope.

Optional `model-evidence.json`, tied to the executable hash, can add debugger
observations. Review complexity and deferral reasons; automatic release currently
defers calls through an original-function trampoline whose exception-unwind
behavior has not been established.

See [Zword setup and prompts](../docs/zword-analysis.md),
[the host workflow](../docs/host-workflow.md) and
[inline repair design](../docs/inline-patch-design.md).
