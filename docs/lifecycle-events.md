# Lifecycle logs and crash details

Mender now records what happened and when, including whether a model generated source or a compiler rebuilt existing source. A successful compilation alone never produces a `patch.source.generated` event.

## Controller timeline

Each incident has an append-only `events.jsonl`. Records contain a UTC timestamp, elapsed milliseconds, run ID, component, event name, process/thread IDs and a small details object. Model requests and decompiler output remain in their existing artifact files; the timeline links to them rather than copying them into an agent's context.

| Event | What it establishes |
| --- | --- |
| `run.started` | A new controller run began. |
| `crash.observed` | The dump was read; details point to `crash-summary.json`. |
| `analysis.started` | A model investigation began, using `live_zword` or `prepared_evidence`. |
| `decompiler.call.started/completed/failed` | A real Zword tool call began, returned, or failed. The record identifies the tool, binary hash, address and saved receipt. |
| `patch.source.generated` | The model returned source after analysis; the source hash and trace identify that response. |
| `patch.source.recorded` | Supplied source was saved. This event alone makes no claim that it was newly generated. |
| `patch.compile.started/completed/failed` | Compilation began, produced a DLL, or failed. Completed records identify the DLL by hash. |
| `validation.started/completed/failed` | Independent validation ran; completion follows the acceptance checks. |
| `analysis.deferred`, `candidate.failed`, `run.failed` | Work stopped without claiming success. |

A decompiler call's completion means the call returned, not necessarily that it yielded usable pseudocode. Inspect `status`, `is_error`, `target_decompiled` and its receipt. The existing model gate still requires successful target decompilation before accepting source when Zword is configured. A preparation response or decompilation of another function does not satisfy it. The `prepared_evidence` mode remains explicitly distinguishable.

The standalone Windows build worker also writes `events.jsonl` in its output directory, so a direct build cannot be mistaken for model generation. Worker records use their own run ID; request/source/DLL hashes connect them to the controller's build receipt.

The controller MCP tool `get_events` reads a bounded page:

```json
{"incident_id":"case-1","offset":0,"limit":10}
```

Pass `next_offset` to continue or poll for more records. It is a byte cursor, not a row number. A partially written last line is left for the next poll. Large details are replaced with an artifact location rather than flooding the response. `get_incident` exposes the crash summary and event paths. Incident export bundles include the timeline, crash summary and any imported debugger evidence.

## Native Windows events

The startup launcher writes `<receipt>.events.jsonl`, for example `startup.json.events.jsonl`. The runner writes `<console>.events.jsonl`, for example `console.txt.events.jsonl`. Existing arguments and stdout behavior are unchanged. Files append across invocations; `invocation_id`, timestamps and sequence numbers distinguish those invocations.

The launcher records:

```text
startup.started
patch.identity.verified
process.created
process.entry.reached
shim.load.started
shim.loaded
patch.installed
debugger.detached
process.resumed
process.exited
```

The runtime shim emits `OutputDebugStringA` messages for bootstrap, installation, trampoline creation, hook activation and installation failure. These run outside `DllMain` and outside the per-call repair path. Set `MENDER_DEBUG_STRINGS=0` in the target environment to disable the shim's debug strings.

The launcher now handles `OUTPUT_DEBUG_STRING_EVENT`, reads ANSI or UTF-16 target strings, and saves them as `debug.output` records. They remain untrusted target output; a string saying “installed” cannot create a verified `patch.installed` event. The latter is emitted only after the actual bootstrap call succeeds. Debug output is bounded per string and per invocation, with an explicit limit event. Lifecycle records continue after that limit.

The runner records process creation, execution, timeout and exit. It does not attach a second debugger to the target. The startup launcher captures target debug strings only while attached. After detachment it can observe process exit through its process handle, but it cannot capture later debug strings or a new exception's register context. That later crash belongs to the dump/AeDebug path.

AeDebug capture writes its own `<dump base>.events.jsonl`: original exception details, debugger attachment, dump creation, detachment and return to WER. The exception event comes from `JIT_DEBUG_INFO`, not from the debugger's attach breakpoint. No change was made to WER completion-event handling.

Logging preserves `GetLastError`; a diagnostic file failure is reported through debug output and does not change patching or exception disposition. Native sidecars remain on the host beside their receipts. They are not yet uploaded as full event streams to the controller; use the patch hash, process ID and UTC timestamps to correlate exported host evidence.

## Crash observations

`crash-summary.json` identifies the exception code/name, dump time, process/thread IDs when available, faulting instruction address, module plus RVA, memory access type/address, and captured registers. An in-page error also retains its underlying status. An unavailable stack is explicitly marked unavailable: the exception context alone is not an unwind.

For an existing dump and CDB output:

```bash
python -m controller.crash \
  --dump /path/to/crash.dmp \
  --debugger-log /path/to/cdb.txt \
  --output /path/to/crash-summary.json
```

To add that debugger output to an incident:

```bash
python -m controller.crash \
  --incident /path/to/controller/incidents/case-1 \
  --debugger-log /path/to/cdb.txt
```

The import binds the supplied output to the incident's exact dump hash and saves `crash-debugger.txt` plus `crash-debugger.json`. It does not rerun CDB or prove that arbitrary supplied text came from that dump. Subsequent reads verify both hashes. The original output remains available to review symbol and unwind warnings. The agent receives up to 16 reported frames; the small `get_incident` response shows up to four. Reports distinguish return addresses from instruction addresses.

A crash observation says where and how execution failed. The diagnosis in `analysis.json` separately explains the suspected cause, proposed correction and uncertainty. For example, a fault in `memcpy` does not by itself prove that `memcpy` is defective.

## Windows API references

The implementation was checked against WinAPIDB's `sdk/debugapi/nf-debugapi-waitfordebugeventex.md` and `sdk/minwinbase/ns-minwinbase-output_debug_string_info.md`, plus Microsoft's [WaitForDebugEventEx](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-waitfordebugeventex), [OUTPUT_DEBUG_STRING_INFO](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-output_debug_string_info) and [OutputDebugStringA](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-outputdebugstringa) references. `WaitForDebugEventEx` opts the debugger into Unicode output; a dynamically resolved fallback retains compatibility with older hosts.
