# Timed crash repair evaluation

The run beginning `2026-12-22T02:10:30Z` covers all 14 corpus bug classes on x64
and x86. The original logs, machine-readable observations, and generated binaries
are retained in a separate local archive. The [technical walkthrough](runtime-repair-technical-report.md)
includes the reverse engineering, repair logic, timings, and complete replacement
source listings so it can be read without those private artifacts.

Codex first reproduced the crashes, called the actual Zword stdio MCP server on
the unchanged Windows executables, and then authored the replacement C. Compilation
and execution ran on the dedicated Windows VM. Zword MCP ran locally on Linux;
the Windows guest had the CLI but not its MCP executable. Requests and replies,
partial decompiler status and parser/worker follow-ups are retained in the run.

The test path is a native startup debugger installing the compiled repair DLL's
inline hook in an unchanged process, detaching, then allowing execution. The DLL
stays resident. Known ABI contracts supply types/calling conventions; this run
does not demonstrate autonomous ABI inference or recovery of the original crashed
process. No patch was published to a fleet or sent to a vendor.

Each input has a fresh original-process baseline and two candidate-process
executions. Independent acceptance compares output, exit status and timeout
behavior. Additional native probes check edge cases and 100 measured repetitions,
handle counts, private memory growth and actual worker creation/completion. Those
probes call the DLL directly; they supplement the separate hooked-process tests.
Memory growth tolerance is 64 KiB; this is not a long-term soak or exhaustive
allocation/thread/API failure-injection test.

This is an engineering evaluation, not a blinded unknown-bug benchmark. Codex
had access to the fixture source and public behavior requirements. No repair was
baked into the original applications or generated when preparing the corpus.

## Repeat the workflow

With `build/crash-corpus-host` prepared and the dedicated VM running:

1. `tests/start_repair_evaluation.sh RUN_DIRECTORY` builds matching native launchers
   and records fresh crash/control observations.
2. `python -m tests.repair_evaluation_mcp --help` describes the actual MCP client.
   Run decompilation and inspect the saved evidence before authoring repairs.
3. Write incident-specific C under `RUN_DIRECTORY/authored/`, then run
   `python -m tests.prepare_repair_evaluation RUN_DIRECTORY` to bind requests to the
   observed binaries, ABI and shared runtime. It never creates repair logic.
4. `tests/run_repair_evaluation.sh RUN_DIRECTORY` builds and tests on Windows.
   `MENDER_EVAL_SAMPLES` can select a comma-separated subset for diagnostics.
   Failed attempts remain in `trials/`, with their exact submission archives.
5. `python -m tests.report_repair_evaluation RUN_DIRECTORY` independently rechecks
   artifact identity, console files, contract observations and detach receipts.
   A failed latest attempt remains a failure in the report.

Set `MENDER_TEST_PYTHON` to the project's Python environment for shell commands.
Timing uses monotonic clocks for individual operations and UTC for chronology.
Shared authoring/setup time is recorded separately from per-case build/test time;
the wall total includes investigation and failed attempts.
