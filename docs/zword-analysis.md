# Model-driven analysis with Zword

`mender-model-agent` now connects directly to Zword MCP. The model asks for
decompilation, follows callers or callees, and requests additional pages before
returning replacement C. You do not need to write a decompiler adapter or prepare
a `model-evidence.json` file for this path.

The connection is in [controller/zword.py](../controller/zword.py). The model
conversation and the repair prompts, `SYSTEM` and `ZWORD_SYSTEM`, are in
[controller/model_agent.py](../controller/model_agent.py). The first prompt defines
the repair's C interface and response format. The second explains how to use Zword,
check incomplete evidence and request more information.
`DISCOVERY_SYSTEM` in [controller/discovery.py](../controller/discovery.py) asks
the model to identify the target and infer its signature when there is no contract.

## Configure and run

Install Mender and a compatible `zword-mcp` executable. Copy
[controller/model.example.json](../controller/model.example.json) to your deployment
configuration and set the model endpoint, model name, Zword path, Windows build
configuration and independent validation command. The model endpoint must support
OpenAI-style function tool calls. The Zword section is:

```json
{
  "zword": {
    "command": ["zword-mcp"],
    "tools": ["decompile", "find_function", "callers", "callees", "list_functions", "read_function"],
    "max_tool_calls": null,
    "tool_reply_bytes": 8192,
    "max_context_bytes": 32768,
    "call_timeout_seconds": null,
    "analysis_timeout_seconds": null
  }
}
```

Use `zword-mcp` on the controller process PATH, or configure its installed executable path. Arguments can follow
the executable in the command array. Mender supplies `--store` and `--import-root`
for each attempt and uses stdio transport; do not supply those options yourself.
Each configured tool must exist on the server and accept a binary input. The
default set was checked against Zword 0.2.3. You can configure other binary analysis
tools supported by your server; `decompile` is required.

Analysis has no wall-clock deadline or tool-call quota by default. Omitting the
three optional limits above has the same effect as setting them to `null`. Model
requests also have no default timeout. To set a two-hour analysis deadline, for
example, use `"analysis_timeout_seconds": 7200`. Any explicit limit must be a
positive integer. The driver reports the remaining time or calls when configured;
it does not disable tools early to force a final answer.

When using the dispatcher, its separate `timeout_seconds` setting in `agent.json`
also defaults to `null`. Clear old numeric settings in both configuration files
to use the new defaults; existing explicit limits are still honored. The
dispatcher renews its queue lease while analysis runs, so the lease does not
limit the duration of a job. An operator can still interrupt the job.

Run an incident already collected by the controller:

```bash
mender-model-agent --root /var/lib/mender \
  --incident INCIDENT_ID --config /etc/mender/model.json
```

With an independent application contract, the driver uses its target ABI and
required behavior, then runs the configured Windows validator. Without a valid
contract, the default is to investigate the crash and compile an experimental
candidate from the inferred signature. That path stops before execution and
publication. The model's proposed behavior cannot supply its own acceptance oracle.
Use `--investigate-only` to save a proposal without compilation, or configure
`"discovery": {"enabled": false}` to retain the contract-required deferral.
The [investigation guide](unknown-binary-investigation.md) explains this workflow.

When a crash dump is present, the driver verifies its hash and reads a bounded
exception summary: the exception code and parameters, captured CPU registers,
fault module and RVA. WOW64 contexts are decoded as x86 even when the dump describes
an x64 operating system. Candidate file addresses are labelled as metadata matches;
the dump does not establish that loaded code was identical to the file. A missing
dump is an explicit evidence gap, and a corrupt or mismatched dump defers the job.

## How the model investigates

The driver copies the original executable and available incident DLLs into a
private directory, checks their hashes, and verifies the target's architecture
and entry bytes. It converts the contract's RVA to a virtual address using the
PE image base. With a contract, the model receives that address, the public behavior requirement,
the ABI and a small module list. Without one, a matched fault address is only a
starting point; the model must select an actually decompiled function and cite
evidence for its signature. Acceptance cases, previous replacement binaries
and signing keys are not placed in Zword's import directory.

The model has these function tools:

| Tool | Purpose |
| --- | --- |
| `zword_tool_schema` | Read a tool's current arguments from the connected Zword server. |
| `zword_call` | Invoke that native tool on the target or another incident module selected by SHA-256. |
| `read_analysis_artifact` | Read a saved result again, or fetch its next byte page. |
| `read_crash_memory` | Read up to 4,096 bytes at a runtime address from the verified dump, when present. |

These tools are offered to the configured model by the driver. An interactive
client using `mender-mcp` still connects its own analysis tools separately.

Mender fills in binary paths itself and checks the model's arguments against
Zword's schema. A response associated with a different binary is rejected. Native
tool errors are returned as evidence gaps, allowing the model to correct a call.
Successful decompilation of the exact repair target must be observed before replacement source
is accepted. Server failures and exhausted operator-configured limits cause an explicit
deferral rather than a claim that analysis succeeded.

With a contract, the final response goes through the existing analysis recorder,
C compiler, complexity checks, independent Windows validator and release gates.
Without one, the investigation and optional compiled candidate remain experimental.
The model cannot publish a repair by saying that its tests passed.

## Keeping the context small

Each model request, including its messages and tool definitions, is limited to
32,768 UTF-8 bytes by default. This is a byte limit, not a token estimate. Tool
replies are at most 8,192 bytes, including their JSON envelope, and can be smaller
when the prompt has little space left. The driver removes older complete tool
exchanges when necessary and keeps a compact index of recent saved artifacts so
the model can reread them. Every request and response remains on disk.

A full saved result can contain up to 1 MiB. Each input binary is limited to
128 MiB, with at most 32 listed dependency modules. Paging and context eviction
keep each model request small without restricting how many investigation steps
the model can take. If `max_tool_calls` is explicitly configured, it counts schema
reads and artifact pages as well as native Zword calls. The repair loop's separate
`max_attempts` setting limits retries after a failed attempt, not the duration or
number of tool calls within an ongoing analysis.

`max_output_tokens` is also optional and defaults to `null`. Mender omits
`max_tokens` from model requests unless a positive integer is configured. The
provider may still enforce its own response limit. Some models count internal
work against that allowance and can exhaust it before returning an answer.
Mender reports this explicitly when the endpoint returns `finish_reason: length`
and does not accept the incomplete response as a completed repair.

There are two kinds of pagination. An artifact's `next_offset` is a UTF-8 byte
position passed to `read_analysis_artifact`. A native Zword result can also contain
`next_offset` or `next_call` for more pseudocode; those instructions go back to
`zword_call`. The prompt explains the distinction. A partial result remains
partial even when its entire saved artifact has been read.

## Inspecting a run

Under `incidents/<id>/model-runs/<run>/attempt-<n>/`, the driver saves:

| File or directory | Contents |
| --- | --- |
| `000-request.json`, `000-response.json`, ... | Exact model request and response bodies, without HTTP authorization headers. |
| `tool-turns/` | Model tool calls and the bounded replies it received. |
| `zword/server.json`, `zword/server.log` | Server identity and stderr. |
| `zword/tool-schemas.json` | Schemas discovered during initialization. |
| `zword/calls/` | Native requests, full responses, binary identity and elapsed seconds. |
| `zword/artifacts/` | Saved evidence pages and an index with sizes and hashes. |
| `zword/inputs/`, `zword/store/` | Verified analysis inputs and that attempt's Zword workspace. |

An investigation uses `discovery/` for target/signature inference and
`candidate-<n>/` for replacement generation. Each has the same transcript layout.
The run's `investigation.json` links its proposal, evidence and candidate. Use
`get_investigation` and `read_investigation_artifact` on `mender-mcp` for bounded
access; include the returned `run_id` while paging.

An optional incident `model-evidence.json` can add debugger observations. It must
match `source_sha256` and fit in 16,000 bytes. Existing installations can retain
their `evidence_command` adapter or omit Zword and use the prepared-evidence path.
The external debugger/decompiler adapter also runs without a default timeout.

## Tests

`python -m unittest tests.test_zword tests.test_model_agent -v` exercises the model
HTTP exchange and an independent stdio MCP test server. It covers follow-up calls,
paging, context eviction, module identity, startup failures, explicit timeouts and
deferrals. It also checks analysis beyond the old 16-call quota with no model
request timeout or output-token setting. Dispatcher tests cover lease renewal,
interruption and an explicitly configured job timeout.
The test model's fixed replies are protocol fixtures, not generated crash repairs.

To test against an installed Zword server as well:

```bash
MENDER_ZWORD_MCP=zword-mcp \
MENDER_MINGW_X64=/usr/bin/x86_64-w64-mingw32-gcc \
python -m unittest tests.test_zword_live -v
```

That optional test compiles an original Windows executable and sends it through
the actual server. Its scripted model makes the test reproducible. It does not
execute a repaired Windows process or publish a candidate.
