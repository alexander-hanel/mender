# Deployment status

The [review of unfamiliar binaries](new-binary-review.md) covers the subsequent
loader, ABI, crash-evidence and validation corrections, with native Windows checks.

The reference deployment now uses an unchanged executable: it does not load a
shim itself. A native startup debugger installs the generated inline repair and
detaches before the executable entry point continues. The model trial generated
replacement C from actual Zword evidence, compiled it into a Windows DLL, passed
independent tests and published it. The original source and acceptance cases were
withheld from the model. This is evidence for the division reference, not a claim
that arbitrary bug repair is solved.

| Earlier weakness | Current handling | Remaining boundary |
| --- | --- | --- |
| Application must cooperate | Native startup launcher loads and installs the DLL in an unchanged child. | Route launches through it; TLS/DllMain failures before entry are too early. SCM-hosted services need a service-manager adapter. |
| Exit code treated as correctness | Separate contract, original crash/hang, repeated candidate runs, two regressions, exact output and optional file hashes. | Tests need meaningful application behavior; they cannot prove untested semantics. |
| Model loop incomplete | Built-in Zword MCP client supports target/signature investigation before a contract exists, bounded dump-memory reads and experimental compilation. With a contract, generated C feeds validation and release. | Configure Zword, the model and Windows builder. Publication requires independent behavior and signature checks. |
| Self-asserted ABI | Evidence-linked inference is recorded separately from independent contract agreement. Typed compilation and module/entry verification still apply. | Evidence links do not prove inferred types. Aggregate/vector/variadic ABI, hidden state and ownership remain limits. |
| Concurrent unload/unwind | Startup DLLs remain loaded; removal is refused. Original-trampoline calls defer automatic release. | No general live uninstall or generated-trampoline unwind support. |
| Weak dump attribution / small limit | Streamed dump-module parsing, PE metadata comparison, 2 GiB configurable limit, explicit oversize notices, dependency snapshots. | Metadata cannot prove mapped memory equals disk. Collection currently begins with crashes, not spontaneous hangs. |
| Finite process assumption | Separate long-running lifecycle, hash-verified readiness probe, PID/start-time and health monitoring. | Product-specific readiness and recovery are required; no restoration of lost process memory. |
| Compiler access | Native Windows worker in a dedicated VM, Windows job limits, source-only requests and toolchain receipts; explicit Linux fallback. | Default compiler access follows its VM account permissions. Keep controller secrets off this worker. Candidate execution needs separate validation. |
| Excessively complex repairs | Configurable source score, token budget and explicit deferral reasons. | Lexical heuristics cannot discover all semantic complexity or disguised side effects. |

The installer packages collection, acceptance, lifecycle and startup components,
supports upgrade rollback and restores WER enrollment on uninstall. HTTPS,
per-host credentials, immutable patch identities, signed manifests, offline cache,
per-host blocking and vendor bundles are implemented. Separate validation hosts
can be authorized through the originating host's `validators` policy; credentials
need not be shared with the application host.

Fleet rollout still needs organization-issued code-signing artifacts, application
contracts and representative workloads, launch/service integration, operational
monitoring, backup/recovery and staged release. Automatic patching remains limited
to candidates meeting the configured acceptance, ABI and complexity gates.

The later [28-case repair evaluation](repair-evaluation.md) extends execution
coverage beyond division to all 14 Windows crash classes on x64 and x86. It uses
actual Zword MCP, replacements written during the run, native Windows compilation,
startup inline patching and debugger detach. Additional checks observe resource
counts and real worker threads. It also corrected x86 ASLR entry verification and
retains the failed attempts. This controlled evaluation used known ABI contracts
and visible fixture source; it is not evidence of autonomous unknown-bug repair or
automatic x86 fleet release.
