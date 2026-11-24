# Architecture

How the port is put together today, and what the roadmap changes.

## The idea

The original `Psychonauts.exe` is 32-bit x86 Windows code. The port does not
rewrite the game and does not emulate it at run time. Each original function is
translated once, ahead of time, into C that performs the same operations on a
simulated 32-bit machine state. That C is compiled for the target CPU. Calls
that leave the game (Windows, the C library, Direct3D, sound) are answered by
native code written for this project.

Two terms used everywhere:

- **Guest:** the game's own 32-bit world: its code, memory, stack and pointers.
- **Host:** the real machine and operating system the port runs on.

## Translation pipeline

```mermaid
flowchart LR
  EXE[Psychonauts.exe<br/>hash-checked, never modified] --> PREP[prepare_executable<br/>private analysis copy]
  CSV[function boundaries<br/>from psychonauts-decomp] --> DISC[discover_sh2_functions<br/>strict proof per function]
  PREP --> DISC
  DISC --> XR[xboxrecomp translator<br/>from SH2-NX, pinned]
  XR --> C[generated C<br/>ignored, in build/]
  C --> CC[gcc x86-64<br/>gcc aarch64<br/>devkitA64]
  CC --> BIN[test binaries<br/>Switch NRO]
```

| Step | Code | Notes |
|---|---|---|
| Identify and inspect the executable | `tools/pipeline/inspect_pe.py`, `prepare_executable.py` | Unknown hashes are refused. |
| Find function boundaries | `tools/pipeline/discover_sh2_functions.py`, `automatic_worklist.py` | A function is accepted only with proven start, end and control flow. 10,034 accepted, 2,971 rejected. |
| Translate to C | pinned `xboxrecomp` in `references/sh2-nx/third_party/` plus small adapters in `tools/pipeline/sh2_compat.py` | The translator is not modified. |
| Whole-game build | `tools/pipeline/regenerate_game.py` | Cached per function; a full rebuild with a warm cache takes about 25 s. |
| Live start-up build | `tools/pipeline/automatic_startup.py`, `tools/validation/validate_manifest.py` | Builds only the functions listed in `manifests/profiles/engine_frame_profile.json`, with tracing. |

Generated C, objects and caches live in `build/` and are never committed,
because they derive from the game.

## The guest environment

- A 4 GiB address window holds the guest. Guest pointers are 32-bit offsets into
  it. Host pointers are never stored in guest memory; host objects are referred
  to by handles.
- The executable's sections are mapped at their original addresses with their
  original permissions. Stack, heap, thread block (`FS`), exception frame chain
  and C runtime data are laid out as Windows would.
- CPU registers are thread-local global variables shared by all generated
  functions (the SH2-NX ABI). x87 and SSE state are modelled where the game uses them.
- Calls to imported functions go through tokens: the import table holds a
  marker value, and calling it enters a native bridge that reads arguments from
  the guest stack and writes results back.
- Anything not implemented stops the run and reports the exact address. Nothing
  returns a made-up success.

## Run-time code today

| Part | Where | State |
|---|---|---|
| The game program | `runtime/guest/sh2_calls_host.c` built with `SH2_GAME_PROGRAM`; start-up in `runtime/guest/game_loader.h` | Loads and checks the executable itself; runs until the first stop. |
| All translated game code | start-up profile build plus the whole-game build (`regenerate_game.py --live-calls`) | About 10,200 functions; indirect calls run only proven entries. |
| Windows, C library, COM, DirectInput bridges (C) | `runtime/guest/`, `runtime/crt/` | Answered when reached; anything else is a stop by name. |
| Threads | `runtime/guest/guest_threads.h` | One guest thread runs at a time, switching only at waits (decision D7). |
| `setjmp`/`longjmp` | `runtime/guest/nonlocal_jump.h` plus a native `setjmp` at each `_setjmp3` call site | Real unwinding; jumps that would need exception handlers stop. |
| The same behaviors modelled in Python for the old x86 reference | `tools/contracts/` | Used only by the older full-replay checks; the replay check needs none. |
| Direct3D 9 objects and resources | `tools/graphics/d3d9_*.py`, with the native core in `runtime/d3d9/` | Device and window run in a separate Python process reached over a Unix socket (`runtime/guest/window_host.h`). |
| Shader translation (shader model 2 to GLSL) | `tools/graphics/shaders/` (C++) | Native. See `tools/graphics/shaders/SUPPORT.md`. |
| Switch programs | `diagnostics/switch_*` | Start-up and display tests from Phases 20 to 25. |

Decision D5 (roadmap M3) moves the Direct3D device, shaders and window into the
program as well, so no Python runs at all while the game runs.

## Checking against the original

```mermaid
flowchart LR
  IN[same starting state] --> N[native build<br/>8 variants]
  IN --> U[original x86 bytes<br/>in Unicorn]
  N --> CMP{same registers,<br/>memory, call trace?}
  U --> CMP
```

- The reference executes the original machine code in the Unicorn CPU emulator.
- The eight native variants are x86-64 and ARM64 (under QEMU), each at `-O0` and
  `-O2`, each with two ways of looking up functions.
- Behavior of Windows functions is pinned by measurements taken on real Windows
  (`tools/windows/`, results in `manifests/windows/`).
- Day to day: `tools/frontier/pilot.py` runs natively to the next stop;
  `tools/frontier/verify.py` runs the eight-way comparison.

Today every comparison replays from process start. Roadmap decision D1 replaces
that with recorded intervals that are replayed independently.

## Graphics path

Direct3D 9 calls from the game are answered by project code that drives OpenGL.
The game requires pixel shader 2.0. Its shaders are translated from Direct3D
bytecode to GLSL at load time. Details and current support are in
[GRAPHICS.md](GRAPHICS.md).

## Switch specifics

- Built with devkitPro/devkitA64 and libnx as an NRO homebrew program.
- The game executable and data are read from the user's SD card; the NRO holds
  only translated code and metadata.
- Guest memory uses the mapping scheme proven on hardware in Phase 21; see
  [SWITCH_MEMORY.md](SWITCH_MEMORY.md).
- Graphics will use EGL and Mesa's OpenGL, the same stack SH2-NX uses.

## External pieces

| Piece | Role | Licence note |
|---|---|---|
| `references/sh2-nx` | Source of the translator (xboxrecomp, MIT) and of run-time helpers read at build time | SH2-NX's own code has no stated licence; see `THIRD_PARTY.md` |
| `references/psychonauts-decomp` | Function boundary list | MIT |
| `references/nfsmw-recomp` | Origin of the vendored shader decoder | MIT |
| `game/` | The owner's game files | Never modified, never committed |
