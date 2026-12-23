# Windows crash corpus

This is a collection of buggy applications and triggering inputs, chosen by bug
class rather than by the repair engine's current capabilities. It contains no
reference fixes, replacement function bodies, fixed-build switch, static patch
bytes or repair DLLs. An agent must diagnose an observed failure and generate its
candidate during an actual repair run. Test preparation does not invoke a model.

The [application source](../tests/windows_crash_corpus.cpp) uses ordinary Windows
APIs and the MSVC runtime. It has no shim loader or repair-aware callback. Exports
provide known function boundaries and independent ABI declarations for evaluating
the repair engine; discovering an unknown application's ABI is a separate problem.
The [catalog](../tests/crash_corpus.py) defines inputs and expected behavior, without
implementing that behavior as a replacement. It is independent of repair policy.

| Case | Application failure | Reproduced termination |
| --- | --- | --- |
| `allocation` | Dereference an unchecked `VirtualAlloc` failure | Access violation |
| `export` | Call a missing optional `GetProcAddress` result | Access violation |
| `lifetime` | Read a page after `VirtualFree` | Access violation |
| `file` | Use data after failed `CreateFileA`/`ReadFile`, or an empty read | Access violation |
| `utf8` | Use output after `MultiByteToWideChar` rejects malformed input | Access violation |
| `bounds` | Trust a declared record length beyond the available buffer | Access violation |
| `stack` | Copy an overlong label into a stack buffer | `/GS` fast-fail, `0xc0000409` |
| `recursion` | Recurse without a nesting limit | Stack overflow, `0xc00000fd` |
| `overflow` | Wrap the allocation size, then initialize too many heap records | Access violation |
| `handle` | Treat a failed event open/wait as a usable result | Access violation |
| `async` | Free memory before a worker thread finishes reading it | Access violation |
| `deadlock` | Two workers acquire critical sections in opposite order | Timeout, runner exit 124 |
| `exception` | Let invalid/out-of-range numeric settings escape as C++ exceptions | Runtime fast-fail, `0xc0000409` |
| `double-free` | Free the same private-heap allocation twice | Heap corruption, `0xc0000374` |

The cross-thread cases use events to reproduce the problematic ordering without
depending on sleep timing. The buffer-read case uses a protected adjacent page.
Stack overwrite uses the real compiler cookie check, and double-free uses the
Windows heap's corruption termination. The suite does not substitute synthetic
`RaiseException` calls for the bugs. Deadlock is included as a hang, not mislabeled
as a crash.

## Run the reproducers

With the dedicated VM running and the
[Windows worker](windows-build-worker.md) provisioned:

```bash
MENDER_TEST_PYTHON=.venv/bin/python tests/run_crash_corpus_hyperv.sh
```

The script builds x64 and x86 executables with MSVC, keeps `/GS` enabled and runs
each input twice in a fresh working directory. Every class has at least two
valid-input controls. The runner bounds execution time and kills descendants of
hung processes. Results are saved under `build/crash-corpus/<run-id>/`, with hashes,
compiler/SDK metadata, individual exit codes, console output and durations.
The summary retains every class. An unexpected exception, a timeout in a crash
case, or incorrect control output fails the baseline; the command returns failure
after preserving all available results. Such cases are not dropped from counts.

When Zword is installed on the guest, the run also saves bounded decompiler
evidence for the x64 exports and relevant worker functions. Partial and missing
evidence remain explicit. These artifacts are analysis output, not generated
repairs. Raw console output is retained on disk rather than sent to the model.

## Use the cases with the host workflow

Export an executed corpus into a new package directory. Set
`MENDER_CORPUS_GUEST_ROOT` to the full Windows path where you will copy the package:

```bash
python -m tests.prepare_crash_corpus \
  --results build/crash-corpus/RUN_ID \
  --output build/crash-corpus-host \
  --windows-root "${MENDER_CORPUS_GUEST_ROOT:?Set the full guest destination path}"
```

The export contains buggy executables, `contracts/*.json`, `samples.json` and a
catalog. Each sample gets a distinct executable name so WER enrollment can
distinguish cases. It checks the observed executable hash and repeated baselines
before preparing a contract. A failed baseline remains listed as unconfirmed.
No incident, model response, repair source, patch DLL or publication is created.

Copy the package to the selected Windows path, merge its `samples` into the
configured host's samples and set each sample's `writer_identity` for that host.
Install the identical contracts on the controller and independent validation host
as described in the [host workflow](host-workflow.md). Then execute a sample through
that workflow. The observed crash is what starts collection and agent diagnosis;
the agent generates and compiles its candidate at that time. Expected acceptance
outputs stay outside the model input.

The hang case also remains in the catalog, although WER crash collection alone
does not detect a deadlock; it needs the existing bounded execution path or a hang
detector to submit an incident. Similarly, x86 baseline coverage does not silently
enable automatic x86 repair release. These are tooling gaps for the suite to expose.

## Evidence and interpretation

The verified native run reproduced all 14 classes on both architectures: 45 input
cases, each repeated twice, for 180 executions. Those are reproduction and control
results. No repair was attempted or generated during that baseline-only run.

The baseline's logs and prepared package are retained with the private evaluation
artifacts, outside this source distribution. The package contained 28 independently
named buggy applications and contracts, without repair source or DLLs.

Return-value tests alone do not prove preservation of memory ownership or thread
semantics. The public requirements retain those obligations, and the later [repair evaluation](repair-evaluation.md) adds resource counts and
actual worker-thread instrumentation. Stress/soak tests, exhaustive failure
injection and product binaries remain needed for broader validation. The corpus does not omit those classes simply
because the present validator cannot fully check them.

API references consulted through WinAPIDB include
`sdk/memoryapi/nf-memoryapi-virtualalloc.md`,
`sdk/stringapiset/nf-stringapiset-multibytetowidechar.md`,
`sdk/heapapi/nf-heapapi-heapsetinformation.md` and
`sdk/synchapi/nf-synchapi-waitformultipleobjects.md`.

The separately authorized repair execution stores generated C and DLLs under
`build/repair-evaluation/`, after fresh reproduction and MCP inspection. Those
artifacts are not part of the corpus package or prewritten answers to its cases.
