# Project history and review

A start-to-finish summary of the 54 phases between 2026-10-18 and 2026-11-09,
followed by an assessment. Raw evidence is in the ignored `build/phaseNN/` folders.

"Functions" below means original machine-code functions translated to C and
compiled. "Verified" means the native builds (x86-64 and ARM64 under QEMU, at
`-O0` and `-O2`, with two dispatch methods: eight builds) ended in the same game
state as the original x86 code run in the Unicorn emulator.

## Timeline

Dates between the known commits are approximate.

| Phases | Dates | What was achieved | Verified size |
|---|---|---|---|
| 1 to 2 | Oct 18 | Feasibility study. Executable identified by hash. First translated function (`lua_gettop`) matches x86. | 1 function |
| 3 to 6 | Oct 22 | Calls between functions, function manifests, ARM64 builds under QEMU. | 4 small groups |
| 7 to 12 | Oct 22 to 23 | The real program entry point, stack cookie, thread block, exception frames, start-up lock, C start-up table. | under 20 functions |
| 13 to 19 | Oct 23 to 25 | Automatic discovery of what start-up calls. All 1,648 C++ static initializers run and return. Execution reaches the game's own `main` and stops at Steam. | 1,732 functions |
| 20 to 25 | Oct 25 to 27 | Nintendo Switch test programs. The start-up code above runs on a physical Switch (Phase 21). Display and shutdown problems on the console investigated; clean shutdown confirmed by the owner (Phase 24). | 1,805 functions |
| 26 | Oct 27 | Whole-game translation: 10,034 functions (79.5% of the code section) translated and compiled for both CPU types in a cached pipeline. Kept separate from the live build. | not executed |
| 27 to 31 | Oct 28 to 29 | Thread-local storage, DirectInput, COM, the DirectX diagnostic query, configuration file reads. Execution reaches `Direct3DCreate9`. | not summarized here |
| 32 to 38 | Oct 29 to 30 | Direct3D 9 object, capabilities, a device backed by a real OpenGL context, queries, render-target texture, gamma. Found that the game requires pixel shader 2.0. | not summarized here |
| 39 to 44 | Oct 30 to 31 | Shader translator (shader model 2 to GLSL) with 55 pixel comparisons against real Windows. The game passes its shader version checks. | 1,886 function starts |
| 45 to 49 | Oct 31 to Nov 7 | Textures (single-channel, colour, cube, mipmaps), vertex and index buffers, the first native C graphics code (`runtime/d3d9/`), exact math functions. | 1,991 functions, 86 M instructions |
| 50 to 52 | Nov 7 to 8 | Camera set-up entered; D3DX matrix functions measured against the real DLL. | 2,048 functions |
| 53 to 54 | Nov 8 to 9 | Camera returns. Lua starts and loads its script pack. Resource and animation set-up. 514 original shaders compile. Sound switched off with the game's own `-nosound` option. Tools and docs reorganized. | 2,624 functions, 267.7 M instructions (2,964 unverified) |

Full test suite at the last gate (Phase 50): 617 tests in 43 minutes, all
passing. The quick default suite is 754 tests in about 75 seconds.

## What has been proven

- **The translation pipeline works.** Original x86 code becomes C that behaves
  identically on x86-64 and ARM64, and the whole game translates in under a
  minute once cached.
- **The 32-bit game environment works.** Memory layout, thread block, exception
  frames, COM objects and calling conventions hold up over 267 million
  instructions.
- **The checking method finds real errors.** Comparing against real x86 caught
  translator faults (flags after multiply, a frame-pointer error, x87 precision)
  that would otherwise have surfaced as unexplained game bugs.
- **A physical Switch runs the translated start-up code** (Phase 21) and shuts
  down cleanly (Phase 24).
- **The shader translator is sound** for the shader model 2 subset the game
  uses, including an upgrade path for the older `ps_1_1` shaders.

## What has not been done

- No frame has been drawn, on desktop or Switch.
- No gameplay code has run: execution is still inside start-up.
- Sound, video, controller input, saves and threads are not implemented.
- Nothing after Phase 24 has run on a Switch.

## Assessment

**The pace does not reach the goal.** In 54 phases about 2,600 of roughly 13,000
functions became live and the game is still loading its first resources. The
reasons are structural, not a lack of effort:

1. *Every check starts from the beginning.* Each verified step reruns the whole
   start-up in nine processes. The cost grew from seconds to 39 minutes and from
   megabytes to 12 GB, and the most recent check produced no verdict.
2. *Functions are admitted a few at a time.* Each batch means a rebuild and a
   rerun, although all 10,034 functions were already translated in Phase 26.
3. *Each Windows function is built up to four times:* in C, again in Python for
   the x86 reference, as a Windows measurement, and as tests. Many accept only
   the exact inputs seen so far and will stop again on the next new input.
4. *Graphics went into a Python process* reached over a socket. That was a quick
   way to get a real OpenGL context, but none of it can run on a Switch.
5. *There is no game program.* The run-time code lives in test fixtures that run
   once and exit, so there is nothing that could hold a window open and loop.
6. *Documentation grew by prepending.* Each guide became a log of every phase,
   and the same status was repeated in five files.

**What is worth keeping** is the standard itself: fail closed, measure real
Windows where behavior is unclear, and prove agreement with the original code.
The current roadmap keeps that standard and changes how it is
applied: check by replay in independent intervals, make the whole game live
behind address checks, and build one native runtime that both desktop and Switch
use.

**Known debts carried forward**

| Debt | Where it is handled |
|---|---|
| `longjmp` stops the run (Lua error handling uses it) | roadmap M2 |
| C++ and structured exception delivery not implemented | when a stop shows it is reached |
| 2,971 function candidates rejected by strict discovery | roadmap M2 and M7 |
| `texbem` shaders need bump-matrix constants loaded at draw time | roadmap M3 |
| Cube-map sampling in shaders is not implemented | roadmap M3 |
| D3DX and math measurements come from one CPU (i7-12700H) | noted; revisit only if a mismatch appears |
| Sound disabled with `-nosound` | roadmap M6 |
| SH2-NX source has no licence for redistribution | roadmap M9 |
| Very dense code style in tools and fixtures | cleaned as files move into `runtime/` (roadmap D10) |
