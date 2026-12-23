# Optional Windows / Hyper-V lab

The controller and native build do not require Hyper-V. These integration scripts
use a dedicated, already running Windows VM through an SSH-accessible Hyper-V
host and PowerShell Direct. No VM name, SSH identity or developer checkout is
built into the transport.

## Prepare the guest

Install Python 3.11+, MSVC C++ Build Tools (x86 and x64) and a Windows SDK. Copy or
clone this repository to a directory of your choice in the guest. From that
checkout, install the Python dependencies and create the compiler configuration:

```powershell
python -m pip install -e .
.\tools\provision_windows_builder.ps1 -Config .\worker.json
```

Record the checkout path, `worker.json` path and Python executable path. The
account used through PowerShell Direct must be able to run the tests; host
installer and WER integration tests require an administrator in the guest.

Zword is optional for the corpus scripts. If installed, configure its exact CLI
and/or MCP executable paths rather than searching unrelated directories.

## Prepare the Hyper-V host

Configure Windows OpenSSH and an SSH identity with permission to use Hyper-V and
register a temporary SYSTEM scheduled task. Store a PowerShell `PSCredential` for
the guest in a protected CLIXML file on the host. It must be exported **under
SYSTEM**, the same account that imports it for a job; a file exported under a
normal user cannot be decrypted by SYSTEM. From a SYSTEM PowerShell session:

```powershell
Get-Credential | Export-Clixml -LiteralPath $CredentialFile
```

`$CredentialFile` is a path you choose on the host. Restrict that file and the
bootstrap directory to SYSTEM and administrators. Neither the credential nor its
password belongs in the repository. The SSH key stays in your SSH configuration.

## Configure the controller-side shell

Set these variables in the shell that runs the transport or integration script:

| Variable | Required / default | Meaning |
| --- | --- | --- |
| `MENDER_HYPERV_HOST` | Required | SSH host alias or hostname; optional `user@host` |
| `MENDER_HYPERV_VM` | Required | Exact name of the dedicated VM |
| `MENDER_GUEST_CREDENTIAL` | Required | Absolute host path to the SYSTEM-protected CLIXML credential |
| `MENDER_SSH_CONFIG` | Optional | SSH configuration file; otherwise OpenSSH uses its normal configuration |
| `MENDER_HYPERV_BOOTSTRAP` | `C:/ProgramData/MenderLab` | Host directory for individual job folders and results |
| `MENDER_GUEST_ROOT` | `C:/ProgramData/MenderLab` | Guest directory for individual test/build jobs |
| `MENDER_GUEST_WORKER` | `<guest root>/worker` | Guest checkout prepared above |
| `MENDER_GUEST_WORKER_CONFIG` | `<worker>/worker.json` | Guest compiler configuration |
| `MENDER_GUEST_PYTHON` | `python.exe` on the guest account's PATH | Guest Python executable; set its absolute path if needed |
| `MENDER_GUEST_ZWORD` | Unset | Optional absolute guest path to the Zword CLI |
| `MENDER_GUEST_ZWORD_MCP` | Unset | Optional absolute guest path to Zword MCP |
| `MENDER_TEST_PYTHON` | `python3` | Controller-side Python executable |
| `TMPDIR` | System temporary directory | Local evidence staging |

Windows paths are supplied as data in `lab.json`; spaces in installation paths
are supported. `lab.json` contains locations and the VM name, not the guest
password. The submitted session initializes its own environment from that file;
it does not rely on environment variables already set on the SSH host.

Check the configuration without contacting the host:

```bash
python tools/hyperv_transport.py check
```

Run integration scripts from the checkout after building their required fixtures.
For example, `tests/run_crash_corpus_hyperv.sh` builds the original crash corpus in
the configured guest. It generates no patches. The
[corpus guide](windows-crash-corpus.md) and
[evaluation guide](repair-evaluation.md) describe the remaining stages.

`controller/windows-build.example.json` uses the same transport for repair builds.
Run the controller from the checkout so its relative command resolves correctly.
Only the source request crosses to the worker; incident dumps and signing keys do
not. The transport returns `result.json` and, on a successful build, `shim.dll`.

## Test lifecycle

Take a checkpoint before running integration tests. Collect the evidence, restore
the checkpoint and return the VM to its original state afterward. The scripts
require a running VM and never start, stop or rename another VM.

Temporary scheduled tasks are removed after execution. Unique host/guest job
folders and local evidence folders are retained for diagnosis; remove those
specific folders after collecting results. The transport is an operator-owned
lab adapter, not a multi-tenant worker service. It does not change LAN Party or
other broker configuration.
