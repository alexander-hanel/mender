# Host crash collection and generated repairs

Mender enrolls Windows executables in WER LocalDumps. Optional AeDebug capture
records the original crash before handing control back to WER. It keeps a bounded offline
queue and uploads evidence to an HTTPS controller. Agents receive small summaries,
artifact paths and paged excerpts. Generated replacements are compiled into Windows
DLLs, validated against a separate contract and signed for the exact executable.
The startup launcher can install the repair in an unchanged application and detach.

## Controller and model

Install with `pip install .`. Generated repair DLLs use the native Windows
build worker by default, with MSVC or clang-cl and the Windows SDK. Follow the
[Windows worker setup](windows-build-worker.md) and configure `--build-config`
on the controller. Linux bubblewrap/MinGW cross compilation is an explicit
fallback. Runtime testing executes on Windows.

Configure endpoint TLS and a separate RSA 3072-bit patch-signing certificate/key.
Hosts receive the public patch certificate and distinct tokens. Keep the private
key outside compiler job directories. Start the controller, for example:

```bash
python -m controller.server serve --root /var/lib/mender \
  --hosts /etc/mender/hosts.json --tls-cert /etc/mender/tls.crt \
  --tls-key /etc/mender/tls.key --host 0.0.0.0 --port 8765 \
  --max-attachment-mb 2048 --max-evidence-gb 20 --evidence-retention-days 90
mender-dispatcher --root /var/lib/mender --config /etc/mender/agent.json
```

Use [agent.example.json](../controller/agent.example.json) and
[model.example.json](../controller/model.example.json) as configuration templates.
The model endpoint is OpenAI-compatible; its key is read from the named environment
variable. The driver supplies bounded decompiler/debugger evidence, the ABI and
public `required_behavior`. It does not send the acceptance cases to the model.
It retains requests, responses, candidates and validation results, retries within
a small attempt budget, and publishes only after the controller's release gates.
The dispatcher records `succeeded`, `retry`, `failed` or `deferred`; diagnosis alone
is not a completed repair. Explicitly retry a deferred job after resolving its cause.

Analysis and model/MCP requests have no default timeout or tool-call quota. The
dispatcher's `timeout_seconds` also defaults to `null`; it renews the job lease
while work runs. Lease expiry allows another worker to recover an abandoned job
without imposing a deadline on active analysis. An explicit interruption stops
the child process. To use these defaults with an older configuration, remove its
numeric timeout and call-limit settings or set them to `null`. Operators can
still choose an hours-long timeout when needed.

Set `zword.command` to the installed `zword-mcp` executable. The driver opens a
fresh MCP session for each repair attempt and lets the model decompile functions,
inspect callers and callees, and request more evidence. Only hash-verified incident
executables and uploaded DLLs are staged for analysis. Saved results are paged;
older tool exchanges leave the prompt when its byte budget is reached. See
[Zword configuration and transcripts](zword-analysis.md).

An optional `incidents/<id>/model-evidence.json` can supply fault context or debugger
observations alongside Zword. It must contain the exact `source_sha256` and fit in
16,000 bytes. The existing `evidence_command` adapter remains available to create
that file when missing. With no `zword` configuration, the driver still accepts
prepared evidence for a single model request. The contract must supply the target
and ABI; automatic inference of the correct function signature from a dump is
still outside this driver.

The validation command receives root, incident, candidate DLL and result path.
It runs the Windows host's `-Action validate`, saves the result and posts it using
the validation host's own credentials. A production host policy can authorize
separate enrolled `validators` by host ID. They must also be enrolled for the same
sample. `tests/validate_candidate_hyperv.sh` is a lab bridge for the dedicated VM;
it is not a production enrollment adapter.

For interactive agents, run `mender-controller-mcp --root /var/lib/mender
--signing-key /etc/mender/patch-signing.key --build-config /etc/mender/windows-build.json`.
Use `get_incident`, `list_modules`, `inspect_target`, `record_analysis`,
`build_shim(mode="inline")`, `list_candidates` and `get_candidate`. Raw evidence
stays in storage. See [agent instructions](../agents/host-repair.md).

## Acceptance and complexity

Provision `<controller-root>/contracts/<sample>.json` independently of model output
and install the identical file on the Windows validation host. It contains version
1, the executable hash, ABI, public required behavior and test cases. Require at
least one original crash/hang and two unaffected-input regressions. Every candidate
case repeats at least twice, comparing exact normalized stdout, exit/timeout status
and optional output-file hashes. A signed manifest's health string cannot replace
this contract. `tests/build_startup_fixture.py` produces a reference contract.

The runner writes `<console-path>.capture.json` with stdout/stderr byte counts and
a truncation flag. Acceptance requires complete capture and records
`capture_complete` for every baseline and candidate run. Upgrade the runner and
host scripts together; older validation receipts without this field need a new
validation run. Reusing a runner output path clears its previous timeout marker.

Optional `repair-policy.json` contains `max_complexity` (default 30) and `max_tokens`
(default 800). The score is `ceil(tokens/40) + 3*branches + 15*loops`. Ownership,
thread/lock, external-side-effect, exception, x86 and original-trampoline changes
can also defer release. The metric is a review aid; it cannot prove semantic safety.
There is no model-controlled bypass of a failed contract or missing ABI agreement.

## Host package

Build the native components using the Windows toolchain (or the explicit
`make host-tools` MinGW fallback), then package on Windows:

```powershell
.\host\package.ps1 -Runner .\build\mender-runner.exe -StartupLauncher .\build\mender-startup.exe -Output .\mender-host.zip
Expand-Archive .\mender-host.zip C:\Deploy\Mender
& C:\Deploy\Mender\install.ps1 -Config C:\Deploy\host.json -Destination C:\ProgramData\Mender -SignerThumbprint YOUR_CODE_SIGNING_CERT_THUMBPRINT
```

Sign scripts and native components with your organization certificate before
packaging. The package manifest verifies component hashes; the installer can require
Authenticode signer identity. `-Upgrade`
preserves enrollment/data and rolls back copied files on failure. `-Uninstall`
restores WER/ACL settings and retains incident data unless `-PurgeData` is selected.
The collector runs as a scheduled task. These are installable scripts and a ZIP,
not an MSI or enterprise distribution service.

Use `-EnablePostmortem` for the native AeDebug frontend. Its dumps enter this same
queue; the model and compiler run after capture, without holding up WER.
See [postmortem installation, behavior, and tests](postmortem-capture.md).

See [production host configuration](../host/host.production.example.json).
Set `activation_mode` to `startup` and route the selected application's launch:

```powershell
C:\ProgramData\Mender\launch.ps1 -SampleId division
```

The native startup launcher verifies the executable and DLL, stops at the PE entry,
loads the repair, invokes its installer outside DllMain, detaches and resumes.
The application does not have to load the shim itself. The DLL remains loaded until
exit. Old `direct` activation is retained only for cooperating applications.

Finite runs use `max_run_seconds`. For a long-running process use `lifecycle:
"service"`, `activation_mode: "startup"` and an independent `readiness_probe` with
an executable, SHA-256 and argument array. `readiness_timeout_seconds` defaults to
60. A supervisor leaves the repaired process running; collector scans check its
PID/start time and probe, recording failure and blocking a failed patch. This is a
process lifecycle mode, not registration with Windows Service Control Manager.
Readiness and a meaningful health probe remain product-specific. The current
monitor treats process exit as unhealthy; planned stop/reboot orchestration must
be integrated before using this mode for managed production services.

## Evidence and operation

`max_dump_mb` defaults to 2048 (range 16–16384). Align it with the controller's
attachment limit and the host queue quota. Oversize dumps create durable
`collection-errors` notices. The collector parses module streams without loading
the entire dump and compares the executable's path, PE timestamp, image size and
available checksum. It also rejects an executable newer than its dump. This improves
attribution but does not prove mapped memory is identical to the current disk file.

Dependency DLLs under the application directory or configured `module_roots` can
be copied, hash-checked and uploaded with the incident (up to 32). MCP lists them in
small pages. Evidence quotas and retention include these files. The controller
keeps diagnoses and release history after raw evidence expires.

Hosts verify signed manifests and immutable DLL hashes. A verified cached patch
can be used during an outage within `offline_patch_hours` (maximum 72). Failed
activations block that patch on the host and controller; a previously validated
patch for the same build can be selected for subsequent launches. Startup repair
unloading in a running process is deliberately unavailable.

`controller.server export-incident --root ROOT --incident ID --out report.zip`
includes published source/ABI, diagnosis, validation, manifest and activation
receipts. Raw dumps and binaries require explicit flags. Vendor delivery is a
separate step; no report is emailed automatically.

## Verification

Run `python -m unittest discover -s tests -p 'test_*.py'`. Windows integrations are
`tests/run_startup_hyperv.sh`, `tests/run_host_hyperv.sh` and
`tests/run_service_hyperv.sh`. They use the VM and host selected in the [lab configuration](lab-vm.md) and preserve
logs in a unique directory under `TMPDIR` (the system temporary directory by default). The host test includes a real WER dump enlarged
to exceed 128 MiB, oversize reporting, offline queueing, HTTPS, install/upgrade,
independent rejection of an incorrect repair, signed publication, repeated startup
and offline launches, runner limits and uninstall.

See [deployment status](host-deployment-review.md) for unresolved boundaries.
Correctness remains limited by available evidence and acceptance coverage. A
terminated process must restart; its lost memory cannot be recovered by a patch.
