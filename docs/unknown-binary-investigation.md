# Investigating a binary without a repair contract

Mender can now start with an executable and a crash dump, without being told
which function to replace or what its arguments are. The model investigates the
crash through Zword, proposes a target and calling convention, and can ask the
Windows worker to compile a replacement. That DLL is an experimental candidate.
Independent tests still decide whether it fixes the bug and preserves behavior.

Previously, a missing application contract stopped the driver before the model
ran. That made the automatic path useful only after someone had already supplied
much of the diagnosis. The investigation stage removes that dependency without
treating the model's own expectations as proof of correctness.

```mermaid
flowchart TD
    A[Verified executable and crash dump] --> B[Read exception and registers]
    B --> C[Model examines functions, callers and captured memory]
    C --> D[Propose target, signature and behavior with evidence]
    D --> E{Supported signature?}
    E -->|Yes| F[Generate replacement C and compile on Windows]
    E -->|No| G[Save proposal and missing support]
    F --> H[Experimental DLL and report]
    H --> I[Independent Windows acceptance tests]
    I --> J[Existing release checks]
```

## What the model receives

The driver verifies the incident executable, uploaded modules and dump against
their recorded hashes. It supplies exception details, captured register values,
module metadata and available file addresses. A fault address in a matching
module is an investigation starting point, not an assertion that this is the
right function to replace.

The model can decompile other functions, inspect callers and callees, and choose
another uploaded module. `read_crash_memory` reads at most 4,096 captured bytes
per call. It accepts runtime addresses; Zword accepts preferred-image addresses.
The tool reports missing or partially captured memory explicitly. It does not
read the live process or interpret stack words as a reliable call stack.

Memory lookup supports the minidump's full-memory list, ordinary memory list,
and thread-stack descriptors. The implementation checks descriptor bounds,
overlaps and file changes. The layouts follow the Windows SDK's
[MINIDUMP_MEMORY64_LIST](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory64_list)
and [MINIDUMP_THREAD](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_thread)
structures.

The inputs contain no acceptance cases, source files, symbol maps, previous repair
DLLs or signing keys. The configured model endpoint does receive binary-derived
evidence and selected memory bytes. Choose that endpoint accordingly.

## What counts as a proposal

The discovery prompt is `DISCOVERY_SYSTEM` in
[controller/discovery.py](../controller/discovery.py). It asks for a likely cause,
repair boundary, calling convention, return type, argument types, proposed behavior,
assumptions, alternatives and required validation. Target, signature and behavior
each have a separate confidence assessment, explicitly labelled as the model's
judgment.

Each part must cite saved tool results. The selected function must match a
successful Zword decompilation of the exact module and resolved function address.
Schema responses, failed calls and invented artifact IDs cannot satisfy that
requirement. Mender derives the module hash, architecture, RVA and entry bytes
from the actual executable.

Equivalent calling-convention spellings are recorded and normalized: for example,
`microsoft_x64` becomes `win64`. This does not change argument or return types.

These checks show which evidence was inspected. A cited instruction can still be
misinterpreted. A decompiler may return partial analysis, and a plausible negative
error return may still violate the application's intended behavior. The report
preserves those limitations instead of promoting them into an acceptance contract.

For a supported scalar signature, a second model conversation produces complete
C source using the inferred interface. It must independently decompile that target
before submitting source. The existing Windows builder generates the ABI header,
links Mender's inline-hook runtime and MinHook, and saves the DLL and build receipt.
There are no prewritten repair bytes for this path. An unsupported signature can
still be retained as a proposal, with the compilation gap recorded.

## Running it

Configure Zword, the model endpoint and the Windows builder in
[controller/model.example.json](../controller/model.example.json). Discovery is
enabled by default when Zword is configured:

```json
"discovery": {
  "enabled": true,
  "build_candidate": true
}
```

Run the usual command against a collected incident:

```bash
mender-model-agent --root /var/lib/mender \
  --incident INCIDENT_ID --config /etc/mender/model.json
```

When a valid independent contract exists, the existing contract-driven repair and
validation path runs. Otherwise the investigation path runs. To request just the
investigation, even when a contract exists, add `--investigate-only`. To investigate
without compiling by default, set `build_candidate` to `false`.

Analysis has no default deadline or tool-call quota, and model and MCP requests
have no default timeout. Older configurations can retain explicit limits: remove
them or set them to `null` in the model configuration and, when used, the
dispatcher's `timeout_seconds`. See [the Zword guide](zword-analysis.md) for the
settings, including an optional two-hour deadline. Context paging remains active
throughout a long investigation.

The command returns `status: deferred` after an experimental build, with
`investigation_status: candidate_built` and reason
`independent_acceptance_required`. This means the candidate is waiting for an
independent release decision. It does not mean the analysis or compilation was
skipped. Other reasons identify missing evidence, unsupported signatures or failed
candidate generation. The discovery branch never invokes the validation adapter
or publishes the DLL.

## Reading the evidence without filling the context

The latest report is `incidents/<id>/investigation.json`. Its run ID identifies
the retained copy at `incidents/<id>/model-runs/<run>/investigation.json`.
`discovery/` contains the inference transcript and Zword evidence;
`candidate-<n>/` contains replacement-generation attempts. A successful candidate
also retains the investigation report beside its build outputs.

Call `get_investigation` on Mender MCP for a compact summary. Then call
`read_investigation_artifact` with `artifact_id: "report"` or a cited
`evidence-NNNN` ID. Use `artifact_id: "index"` to list the available evidence,
including results from an investigation that did not reach a proposal.
Follow `next_offset` and retain the returned `run_id` so pages
refer to the same investigation. Artifact pages include their hash. Large summary
fields are listed in `paged_fields` and remain available in the complete report.
An investigation report or index can change while work is running; restart its pagination
if the returned hash changes. Completed evidence artifacts are checked against
their saved hashes.
Candidate source and build output use the existing candidate-inspection tools.

The model conversation has a request-byte budget, described in
[the Zword guide](zword-analysis.md). Older exchanges can leave its active context;
their evidence remains on disk and can be read again in bounded pages.

## What this does not establish

An inferred prototype is not an independently verified calling convention. Hidden
return buffers, C++ ownership, object layout, exceptions and concurrency still
need application-specific examination. The supported compilation interface remains
the existing scalar x86/x64 ABI; the discovery stage does not add aggregate,
variadic or vector calling conventions.

The crash dump also cannot establish the application's intended behavior by
itself. Tests need failing inputs, healthy workloads and resource/lifecycle checks
that were not invented merely to accept the proposed repair. A compiled DLL does
not demonstrate that its target has a hookable prologue or that startup is early
enough to prevent the crash.

JIT-generated, unpacked and self-modifying application code are outside scope.
The current startup installer and its Windows compatibility limits still apply.
Investigation does not resume the original crashed process.

## Reproducing the Windows experiment

[tests/discovery_fixture.cpp](../tests/discovery_fixture.cpp) contains three buggy
applications using file mapping, a guard page and an environment-variable API.
There is no replacement source or shim loader in them.
[tests/windows_discovery.py](../tests/windows_discovery.py) builds optimized
executables, captures their actual exceptions and saves private evaluation data
separately. Run it elevated in a disposable Windows VM with the native Mender tools
already built:

```powershell
python .\tests\windows_discovery.py --worker .\worker.json `
  --output C:\MenderReview\discovery-fixtures
```

Copy only each `incidents/<case>/` directory into the controller's incident store.
Run the model driver without a contract for each case. Do not give the model the
fixture source, private map or `private.json`. Copy generated DLLs back to the
Windows evaluator and write a candidate file of this form, using the actual ABI
from each investigation:

```json
{
  "case-1": {"dll": "C:/MenderReview/case-1.dll", "abi": {}}
}
```

Here `{}` is a placeholder for the complete inferred ABI, not a valid signature.
Then run:

```powershell
python .\tests\windows_discovery.py --output C:\MenderReview\discovery-fixtures `
  --candidates C:\MenderReview\candidates.json
```

The evaluator checks healthy inputs on the original application and repeated
repaired runs through Mender's real startup debugger. It records output, exit
status, hook installation, detach and complete capture. Agreement with the withheld
function map is a separate observation. Passing these controlled fixtures is
evidence for these cases, not a measure of arbitrary product repair accuracy.

## Results from the December 2026 evaluation

Only the file-mapping case produced a validated repair. The experiment used
DeepSeek-V4.1-Flash-1214-DERISKED, real Zword 0.2.3, MSVC 14.44.35207 and Windows
SDK 10.0.26100.0. All three original executables crashed under Windows. Their
source, maps and acceptance expectations were withheld from the configured model.
No replacement source was written before execution.

| Crash | Result | Model and build time, including failed attempts |
| --- | --- | --- |
| Unchecked file-mapping failure | The model selected the application helper, inferred its signature, generated C and compiled a DLL. All eight repaired runs passed, covering missing, empty and valid files. Installation and debugger detach were confirmed. | 6 min 34 sec |
| Zero-length buffer indexing into a guard page | Three investigations failed to produce a proposal: two hit the analysis deadline and one exhausted its response-token allowance. No DLL was built. | 25 min 32 sec |
| Missing environment variable passed to a string-length routine | One investigation correctly selected the application helper but both subsequent code-generation attempts exhausted their response allowance. A later proposal selected the shared string-length routine while its explanation said to repair the caller. No validated repair resulted. | About 33 min |

The environment-variable proposal also used `microsoft_x64` where Mender required
`win64`. Equivalent spellings are now normalized. After that correction, the
evaluation continued code generation through the Python library using the saved
proposal and its original evidence. The first continued attempt exhausted an
8,192-token allowance; the second was stopped before producing source or a DLL.
This continuation is recorded separately. It did not repeat the investigation or
receive an independently supplied repair location or source code.

The model/build runs consumed about **65 minutes in total**, including failures
and the stopped continuation. The continuation's time was measured from its first
model request to cancellation; the other run durations used a monotonic clock.
The eight patched Windows runs and their two original healthy baselines took
2.36 seconds. The other four healthy original runs also passed. These timings
show that the expensive part of this experiment was model analysis. Repeating
whole investigations when useful diagnoses had already been saved added avoidable
work.

The failed runs used analysis deadlines and response-token limits that are no
longer defaults. A temporary attempt to reserve time for a final answer also
restricted follow-up investigation and has been removed. Analysis now has no
default deadline, tool-call quota or request timeout, and Mender leaves the
response-token allowance to the provider unless configured explicitly. Equivalent
calling-convention names are accepted, and provider response exhaustion produces
a clear error. These changes remove avoidable interruptions; the recorded
experiment does not establish that they make diagnosis reliable. A proposed
target can still contradict the model's own explanation.
The automatic command also starts a new investigation on a new
invocation; persisted-work resumption remains a separate library orchestration
step.

After removing the default limits, the controller suite ran 72 tests in 30.774
seconds: 70 passed and two optional integration checks were skipped. The new tests
cover continued tool use, the external analysis adapter, optional limits,
renewable job leases and interruption.
The actual Mender MCP server was also
checked over stdio against all three reports. Report, index and evidence pages
reassembled with matching hashes; the largest reply observed was 6,250 bytes.
No repair was published. The dedicated VM was restored to its original checkpoint
and Off state, the temporary checkpoint was removed, and the five temporary host
job directories were cleaned up.

Raw dumps, binaries and private machine configuration from this evaluation are
not distributed with the repository. The results and limitations above summarize
the historical run; new evaluations write their own incident evidence and receipts.
