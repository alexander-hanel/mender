# Recorded runtime repair demonstration

[Video — journal edit (4:39, 1080p)](media/mender-demo.mp4)

The recording shows a fresh Windows 11 Hyper-V run for CVE-2026-139913 against
`wkssvc.dll` version `10.0.26100.8521`. The guest started without a repair source,
build request or candidate DLL. The clip is silent; waiting periods were trimmed
and repeated validation is labeled at 2×. The original timestamps remain visible.

The current edit matches the [technical case study](showcase.html) in typography,
colour and figures. It was rendered from the retained Hyper-V frames, with cropped
console panels and a light monochrome palette. Captured text and elapsed clocks
are preserved. The chapter boundaries and playback speeds are unchanged; this is
a new visual edit of the same recorded experiment.

## What happened

1. A valid control request succeeded. The malformed request then crashed the
   Workstation Service under full page heap.
2. The new dump recorded a read access violation, `0xc0000005`, at
   `ucrtbase!memcpy+0x17d`. The caller requested 512 bytes from a buffer containing
   a four-byte length header and only 12 bytes of payload.
3. Fresh Zword MCP sessions decompiled the exact helper and caller. Instruction
   bytes confirmed the eight-argument Windows x64 interface and error branch.
4. The active Codex agent wrote a new C guard from that evidence. An external
   model request had remained incomplete and was cancelled without receiving or
   using a source response. This change is identified in the video.
5. MSVC compiled that source with Mender and MinHook in **6.68 seconds**. The
   native lab attachment adapter loaded the DLL, installed the hook and detached.
6. Three valid and three malformed requests passed their respective checks. The
   repair counters reported six calls, three accepted and three rejected. The
   patched service stayed at PID 1248 with the same start time and no extra dump.

The original crashed process exited. The hook was installed in a restarted
service; the demo does not show recovery of the already crashed process.

## The guard

The hook targets helper RVA `0x302a4`. Its wrapper forwards all eight arguments,
including the full-width fourth argument, to `MenderOriginal`. Checks apply only
to successful returns to the verified caller at RVA `0x3077b`.

The returned buffer must exist, contain at least four bytes, declare an even
length, and contain that many bytes after its header. Otherwise the wrapper
returns `STATUS_INVALID_PARAMETER` before the caller reads or copies the data.
The original caller retains the allocation and frees it through its existing
error path. The original decoder implementation is retained.

The source hash was
`39badf5e0c5dd55f11556e8bd667f50890c61ad08368f77db8e9f529c5ea8580`;
the compiled and installed DLL hash was
`76f5f0763f693fc94af6e0d77e4ce74af9d57b596f86a552714333940550cd2d`.
The saved source matched the compilation request, and the installed DLL matched
the compiler receipt. The source-generation workflow took about 738 seconds,
including the incomplete external-provider wait. That is not a successful model
API response time or a general performance benchmark.

## Scope of the result

This was an agent-guided lab investigation with a selected target and reviewed
ABI. The RPC wrapper still discards the decoder error, so a client success status
alone does not prove rejection; the counter transitions and process lifetime were
checked as well. Original-trampoline exception unwinding remains a review item.
This is an experimental guard for the exercised path, not a Microsoft update or
a demonstration of unattended production repair.

The dedicated VM was restored to its original checkpoint and Off state. Other
VMs remained running. Raw dumps, system binaries, machine-specific scripts and
private capture archives are excluded from the public repository. The video and
this account are included; the controlled fixtures under `tests` provide a
separate, reproducible starting point for new installations.

## Chapters

| Time | Content |
| --- | --- |
| 0:00 | Overview and target verification |
| 0:17 | Reproduce the original crash |
| 0:50 | Exception details and length mismatch |
| 1:14 | Fresh Zword calls and decompiled code |
| 1:56 | Newly generated C wrapper and guard |
| 2:32 | Compile on Windows |
| 2:49 | Inline hook and trampoline diagram |
| 3:01 | Install and detach |
| 3:21 | Timestamped native debug-string events |
| 3:35 | Valid and malformed request checks |
| 4:19 | Results and remaining limits |
