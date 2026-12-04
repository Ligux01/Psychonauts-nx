> Physical follow-up (Phase 21): both user-supplied SD logs are now inspected.
> The X alias repro returned 0xD401 with unchanged ProcessMem/RW mapping.
> The protected A run passed all region/guard audits and all 3+1,648 callbacks,
> reaching state 2, lock 0 and the expected Steam boundary with status 0.
> The memory NRO is preserved unchanged.
> Earlier “awaits retest” statements below describe the pre-hardware checkpoint.

# Horizon memory protection correction

## Measured failure and source diagnosis

The user's first physical launch of the preserved
build/switch-startup/psychonauts-startup.nro passed PE loading, then failed
protecting guest 0x00400000+0x1000 with result 0x0000D401 (status 90).
No original initializer executed. The earlier six-case smoke NRO still passed
on physical Switch; that does not validate integrated CRT startup.

The old diagnostic actually called **svcSetProcessMemoryPermission (SVC 0x73)**,
not svcSetMemoryPermission (0x02), on arena+0x00400000 after mapping the guest
alias. The installed libnx result definitions decode 0xD401 as kernel module 1,
description 106, InvalidMemoryState. Invalid address, permissions and handle
have different kernel descriptions. This result supports a mapping-state
problem, but does not by itself establish the address's actual state.

The primary reference is the unchanged local
references/sh2-nx/src/runtime/host.c (SHA-256
636a3f8087fe0016b329357d753a80c5ac61b6c6b8ea549fbbf93400afc952d8).
Its Horizon host_arena_commit, lines 114-126, performs:

1. Page-aligned backing allocation and zeroing.
2. svcMapProcessCodeMemory (0x77) into a code-region shadow.
3. svcSetProcessMemoryPermission (0x73) on that **shadow**, with Perm_Rw.
4. svcMapProcessMemory (0x74) into the reserved guest window.

SH2 never reprotects the final process alias. All its committed guest aliases
are RW. The installed libnx svc.h explicitly describes MapProcessMemory as
mapping code and rodata with RW permission; its destination type is ProcessMem
(0x0F). Code mappings use ModuleCodeStatic (0x08), potentially transitioning to
ModuleCodeMutable (0x09). Permission-change capabilities are part of the memory
state. Merely setting the source/shadow R would not establish a read-only alias.

The extra call was intended to carry the existing PE loader's read-only and
guard guarantees onto Horizon. It used arena+guest_va (not the raw x86 address),
with page-aligned address/size, and the same envGetOwnProcessHandle() used by
SH2's successful commit calls. Those source facts argue against a simple missing
guest-base adjustment or different-handle selection. They are not substitutes
for the physical address/state/attribute queries.

**Source/SDK diagnosis:** the extra diagnostic call targets the final process
alias instead of SH2's code-mapping permission stage. Unsupported reprotection of
the expected ProcessMem alias is the leading diagnosis consistent with 0xD401,
not a claim that its physical state has already been queried.
**Not yet measured:** the actual physical alias state, attributes, permissions
and host pointer at the failure.
A new bounded legacy probe records those fields and repeats the exact old call.
It is intentionally not treated as successful startup.

## Minimal adaptation of the existing SH2 implementation

tools/pipeline/sh2_memory_adapter.py makes checked, unique source substitutions into a
generated copy of SH2 host.c under ignored build/. Reference source is untouched.
It retains SH2's allocator, reservation tracking, guest address translation,
thread creation, TLS and exception capture.

- Writable commits keep the original backing -> code shadow -> RW process alias
  sequence and original error handling. There is no post-alias permission call.
- Read-only commits use the same allocated backing and MapProcessCodeMemory
  directly at the final guest address, followed by SetProcessMemoryPermission R.
  They do not create a writable ProcessMem alias.
- A 4 GiB guest reservation uses libnx virtmemFindCodeMemory so direct code
  mappings have addresses suitable for that SVC; SH2's lock and reservation
  tracking remain in place. The legacy probe uses SH2's original ASLR reservation.
- Headers, section bytes, owned CRT/TIB/stack inputs and the existing reviewed
  guest patches are copied **before** backing is borrowed/mapped. No PE file is
  changed, no game body is rewritten, and no write through borrowed backing is
  used to load protected guest pages.

This is an adaptation of the existing SH2 arena, not a replacement memory
manager. Direct R mappings and a combined code-region reservation still require
physical verification. Reservation or mapping failure aborts; there is no RW
fallback.

The normal Horizon protect operation is now a mandatory query/audit, not another
permission syscall. Every span must have the requested R or RW permission and
the expected mapping type. Read-only PE headers/code/rodata get real kernel R
protection. Writable data, stack, TIB, CRT and bounded heap use SH2 RW aliases.
No original x86 instruction bytes need native execute permission. Only declared
regions are committed; adjacent unmapped guard pages must query Unmapped/None.
The generated profile contains eleven regions: five non-writable image regions
(headers, two code ranges, read-only data and resources) and six writable
data/process regions. Original PE execute flags are retained as guest metadata;
the five non-writable host mappings are R, never RX or RW.
The original PE layout/hash checks, trusted generated dispatch and unresolved
target rejection are unchanged. Linux keeps SH2's original mmap/commit backend
and actual mprotect R/RW guards.

No failed mapping, permission operation or final mapping audit is ignored.
Intermediate backing/shadow query failures are explicitly logged; any final
guest or guard query failure stops before executing original CRT.

## Physical evidence the new diagnostic will collect

Each SVC stage writes SD metadata only: guest VA, derived host pointer, backing
and shadow addresses, raw queried MemoryInfo.type and its low type byte,
attributes, permissions, requested permissions, queried extent, page/refcounts,
exact operation name/ID/result, kernel module/description and query result.
The log also records the real process handle and advertised SVC availability.
A query failure is reported separately from a successful Unmapped query.

The installed SDK documents MemoryInfo.type as the public memory type (low eight
bits), not a full internal capability state. The log's can_set/can_set_process
columns are literal bit tests of that raw field; they are **not authoritative
capability queries**, and a zero must not be treated as proof that the internal
permission-change capability is absent. No protection/audit decision uses those
columns. Use the actual mapping type/extent, attributes, permissions, handle and
the syscall result to assess the failure.

The final audit records every mapped span and every adjacent unmapped boundary.
Logs are flushed after each mapping observation. Failure to create/persist the
diagnostic log stops startup. No executable/asset bytes or guest snapshots are
written to SD by this diagnostic.

- A: normal protected startup -> sdmc:/switch/psychonauts-nx/memory-fixed.log
- X: original SH2 RW header alias plus the old 0x73 call ->
  sdmc:/switch/psychonauts-nx/memory-alias-probe.log

X commits only the first 4 KiB header region, queries before/after, and stops
without executing any original instruction. Expected reproduction is 0xD401;
unexpected success also stops (status 91), never granting a startup PASS.
Successful queries showing a correctly backed, page-aligned RW ProcessMem alias,
with the same valid mapping handle and the old call returning InvalidMemoryState,
would support the unsupported-reprotection diagnosis at the actual target.
A different state/result requires reassessment from the saved evidence.

## Verification

- Six mapping-policy unit tests run on x86_64 and ARM64/QEMU. Their SVC model
  verifies the actual adapted SH2 source's ordering, pre-map initialization,
  retained RW path, R path without aliases, failing-SVC propagation and audits
  rejecting RW mappings for R regions. **This model is not Horizon kernel proof.**
- Eight existing original-x86/SH2-generated comparisons pass at O0/O2 with
  binary/flat dispatch on both architectures.
- The same SD PE loader/console driver compiles and executes on x86_64 and
  ARM64/QEMU; defined registers and the full original-x86 guest memory match.
  Both execute 3 C and 1,648 C++ callbacks, state 2, lock 0, and the actual
  unresolved SteamAPI_Init call at 0x00534695. No result is supplied for that call.
- Focused policy/clock/loader suite: **12 tests in 1.874s, OK**. Malformed/truncated
  and wrong-identity PEs remain rejected before original execution; actual Linux
  RO writes and stack-guard reads remain fatal.
- Offline pinned Podman/devkitPro build passes. NRO0, NACP, ELF64 AArch64,
  generated source hashes and both preserved NRO hashes are checked.
- Linked AArch64 ELF inspection confirms real SDK SVC instructions for
  QueryMemory 0x06, SetProcessMemoryPermission 0x73, MapProcessMemory 0x74 and
  MapProcessCodeMemory 0x77. The unit-test SVC model is not linked into the NRO.
- Input integrity: all 1,790 game files (5,510,238,226 bytes) match the prior
  SHA-256, size and nanosecond-mtime inventory; four reference heads/worktrees,
  both prior NRO hashes and .gitignore are unchanged. No private paths are indexed.
- Full regression: **383 tests in 2479.755s, OK; zero failures, errors or skips**.
  The implementation, test and manifest sources stayed frozen throughout this run.
  Final source/input/artifact integrity checks are saved in
  build/test-work/horizon-memory/integrity.json.

The initial packaging-verifier invocation ran before the second preflight had
finished and correctly refused the artifact. After both comparisons completed,
the cached offline build and packaging verification passed. There was no
compiler/linker failure or bypass of the required preflight gate.

No successful new physical Switch run is claimed.

## Build and hardware retest

Run from the WSL project directory with installed dependencies only:

    export TMPDIR="$PWD/build/tmp" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/build/recomp-deps"
    python3 tools/switch/prepare_switch_startup.py
    python3 tools/switch/preflight_switch_startup.py
    PSYCHONAUTS_RUN_REAL_TESTS=1 PSYCHONAUTS_RUN_ARM64_TESTS=1 python3 -m unittest tests.test_horizon_memory tests.test_switch_startup -v
    sh tools/switch/build-switch-startup.sh --prepared
    PSYCHONAUTS_RUN_REAL_TESTS=1 PSYCHONAUTS_RUN_ARM64_TESTS=1 python3 -m unittest discover -s tests -v

The build uses image
551247dfe0524421b8cb608117a767c77823e76608fa2058f0eb5d5398293641
with --pull=never --network=none, a read-only workspace and only its output
directory writable. Running the build script without --prepared also prepares
and preflights. Packaging verification requires both preflights.

New artifact: **build/switch-startup-protection/psychonauts-startup-memory.nro**
(1,404,984 bytes), SHA-256:

    3cab6756697bf484598a423457715faf376c969bd7f03cdef8dde06009ebff0f

Keep the previous psychonauts-startup.nro and six-case psychonauts-nx.nro.
Copy the new NRO alongside them, to:

    sdmc:/switch/psychonauts-nx/psychonauts-startup-memory.nro

Keep the existing owned executable unchanged at:

    sdmc:/switch/psychonauts-nx/Psychonauts.exe

Use the same Homebrew Menu launch mode/environment as the reported failing test.

1. Launch **Psychonauts-NX CRT Memory v0.2.1**, press **X**, wait for the probe to
   finish, photograph its state/attribute/permission/SVC result, then press **+**.
   Status 90 with D401 is the expected reproduction, not a successful CRT run.
2. Relaunch the same new NRO and press **A**. Expected, if Horizon accepts and
   verifies the mappings: PE/memory/TIB PASS; C 3/3; C++ 1648/1648; state 2;
   lock 00000000; unresolved kind 8, target FE000230, call 00534695; CRT diagnostic
   PASS/status 0. This is the declared bounded stop before supplying SteamAPI_Init.
3. Exit with **+** after completion. Retain both SD logs and the screen result.
   Each log is overwritten only by its own mode on the next run. On a failure,
   report the exact detail and log; do not interpret compilation/QEMU as a fix
   confirmed on hardware.

The new diagnostic still uses controlled timing, not the live platform clock.
It stops before a Steam result, window creation, engine startup, graphics/audio
or game input. The 4 GiB code-region reservation and direct R mappings may expose
a further Horizon constraint; it will be explicit and fail closed.

## Changed project files

- tools/pipeline/sh2_memory_adapter.py: checked adaptations of unchanged SH2 host.c.
- tools/switch/prepare_switch_startup.py: isolated output and adapter identity.
- tools/switch/preflight_switch_startup.py: new output directory.
- tools/switch/build-switch-startup.sh: isolated offline artifact path.
- tools/switch/verify_switch_startup.py: new title/path and both old NRO checks.
- diagnostics/switch_startup/platform.c: initialize backing before mapping,
  mapping observations, legacy probe, mandatory final protection/guard audits.
- diagnostics/switch_startup/startup_platform.h: adapter hooks and atomic query fields.
- diagnostics/switch_startup/main.c: two-mode selection and measured query display.
- diagnostics/switch_startup/CMakeLists.txt: generated SH2 adapter and separate NRO.
- tests/recomp/sh2_memory_host.c and tests/test_horizon_memory.py: focused modeled
  SVC ordering/failure tests on both installed native targets.
- docs/SWITCH_MEMORY.md, ARCHITECTURE.md, PORT_PROGRESS.md,
  NEXT_STEPS.md and PHASE20_DEVELOPMENT_REPORT.md: evidence and hardware status.

Ignored evidence/artifacts are under build/test-work/horizon-memory/ and
build/switch-startup-protection/. Existing source manifests, dispatch, translator,
SH2 runtime ABI, original files and reference repositories are unchanged.
