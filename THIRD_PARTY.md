# Credits and licences

## Credits

This port stands on other people's work. Thank you:

| Project | What this port uses from it |
|---|---|
| [SH2-NX](https://github.com/cutarev/sh2-nx) by cutarev | Its x86-to-C recompiler is what translates the game during the build (fetched from GitHub by the setup). The port's Switch memory mapping (`runtime/guest/guest_memory.h`) and fixed-function graphics stages (`runtime/d3d9/d3d9_ffp.h`) follow its design, and early versions used its guest heap and small runtime services (all since rewritten here). |
| [xboxrecomp](https://github.com/cutarev/sh2-nx/tree/main/third_party/xboxrecomp) by sp00nz (inside SH2-NX) | The recompiler core and the runtime header `recomp_types.h` compiled into the program. MIT, notice in [LICENSES/xboxrecomp-MIT.txt](LICENSES/xboxrecomp-MIT.txt). |
| [nfsmw-recomp](https://github.com/veritr1x/nfsmw-recomp) by veritr1x | The Direct3D shader decoder and code generator in `tools/graphics/shaders/vendor/` (MIT, licence kept there). |
| [psychonauts-decomp](https://github.com/DrDecki/psychonauts-decomp) by DrDecki | Reference for the game's function boundaries during the build (MIT). |
| [devkitPro](https://devkitpro.org) and [libnx](https://github.com/switchbrew/libnx) | The Switch compiler and system library. |
| [SDL2](https://libsdl.org), [Mesa](https://mesa3d.org), [FFmpeg](https://ffmpeg.org), [OpenAL Soft](https://openal-soft.org), [Ogg and Vorbis](https://xiph.org) | Window, input and graphics; OpenGL on the Switch; the game's movies; sound output; the game's music, all as devkitPro builds them for the Switch. |
| [Capstone](https://www.capstone-engine.org), [Unicorn](https://www.unicorn-engine.org), [pefile](https://github.com/erocarrera/pefile) | Reading and checking the game's x86 code during the build. |

Psychonauts is by Double Fine Productions. This project is not affiliated with or endorsed by
its rights holders, and contains none of the game: everyone builds from their own copy.

## Licences

The root MIT license covers project-owned code only. It does not relicense third-
party code, original game material, external checkouts or generated translations.

## Bundled shader decoder and code generator — MIT

`tools/graphics/shaders/vendor/` contains the decoder/code-generator subset from
[veritr1x/nfsmw-recomp](https://github.com/veritr1x/nfsmw-recomp), kit revision
`eb32cc42623e0e9e868b9d27423a57d5a5cba56b`, copyright 2026 veritr1x.
The upstream MIT [LICENSE](tools/graphics/shaders/vendor/LICENSE) and
[NOTICE](tools/graphics/shaders/vendor/NOTICE) are retained. Local changes and scope are
recorded in [UPSTREAM.md](tools/graphics/shaders/vendor/UPSTREAM.md) and
[SUPPORT.md](tools/graphics/shaders/SUPPORT.md). MIT is compatible with this project's MIT
license. Other components mentioned in the verbatim upstream NOTICE are not
bundled by this subset. No original NFS assets or game translations are included.

## xboxrecomp integration — MIT component, external checkout

Translator/runtime interfaces come from the pinned xboxrecomp subtree used by
SH2-NX. Its MIT notice, copyright 2026 sp00nz, is retained in
[LICENSES/xboxrecomp-MIT.txt](LICENSES/xboxrecomp-MIT.txt) for integration/adaptation
attribution. The translator and generated translations are not vendored here.

The xboxrecomp tree also contains separately licensed LGPL-2.1-or-later xemu-derived
APU/NV2A files. Those files are not included in this repository. Do not describe the
whole dependency tree as MIT or distribute those components without meeting their
own license requirements.

## SH2-NX backend — external, used at build time

The build reads [cutarev/sh2-nx](https://github.com/cutarev/sh2-nx) from ignored
`references/sh2-nx/` (fetched by `tools/setup/build_for_switch.py` at a pinned commit). Its own
`src/` has no licence file in that checkout, so none of it is copied into this repository;
everyone's build fetches it from its own repository. The MIT licence of its xboxrecomp subtree
covers that subtree only.

### What of SH2-NX's own code a built program contains (roadmap R1, 2026-11-20)

None, since 2026-11-20. Until then the build cut pieces out of the pinned checkout (`c3c9c0a`) at
build time: the guest heap and `_aligned_malloc` (from `src/runtime/rt_core.c` and
`src/win32/msvcrt.c`), and `guest_call`, `match_ci`, `rt_fread`, `GetVersionExA` and
`_strnicmp` (from `rt_core.c`, `kernel32.c` and `msvcrt.c`). The heap is now
`runtime/guest/guest_heap.h`, a buddy allocator written for this project; the start-up oracle
models it. The small services are written in `tools/contracts/cpp_startup_contract.py`
(`PROJECT_SERVICES`).

Still read from the checkout but not in the program: `src/win32/user32.c`'s window creation
(`tools/graphics/window_host.py`, a shared library for the Python test harness only),
`src/runtime/host.c` (`tools/pipeline/sh2_memory_adapter.py`, Switch diagnostics only) and
`src/d3d8/d3d8_shader.c` (`tools/graphics/d3d9_host.py`, a desktop test). Read for design but
written here: `runtime/d3d9/d3d9_ffp.h` follows the stage operations of SH2-NX's shader generator,
and `runtime/guest/guest_memory.h` takes the Horizon mapping approach of `host.c`; both are
credited above.

Everything else from that checkout that reaches the program comes from its MIT xboxrecomp
subtree: the translator's output and `templates/runtime/recomp_types.h`.

## Other external inputs

- [DrDecki/psychonauts-decomp](https://github.com/DrDecki/psychonauts-decomp): local
  analysis/function-boundary reference. Its checkout states MIT, copyright 2026
  DrDecki. No reference checkout or original game material is bundled here.
- Python, pefile, Capstone, Unicorn, SDL2, Mesa/OpenGL, QEMU, compiler toolchains
  and devkitPro are external tools/libraries, not bundled dependencies. Their own
  licenses and any binary-distribution obligations remain applicable.
- Windows headers, runtime DLLs and reference execution facilities are external.
  Committed contract fixtures are authored tests and observed API results, not
  copies of Windows binaries. Do not bundle those DLLs.

The source-publication audit found no game files, reference checkouts, generated
translations, build products or credentials in the tracked history. No built program (NRO) is
distributed: everyone builds their own from their own copy of the game.
