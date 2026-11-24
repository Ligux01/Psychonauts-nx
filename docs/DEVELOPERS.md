# For developers

How the port is made and checked. Players need none of this: the guide is the
[README](../README.md).

Psychonauts-NX is a native Nintendo Switch 1 port of **Psychonauts (2005)** made by static
recompilation of the original Windows program: the game's own x86 code, translated to C and
compiled for the Switch, with the Windows, Direct3D 9 and sound services it calls answered by
the runtime here. Every translated function is checked against the original x86 code by replay.

- How it got here: [HISTORY.md](HISTORY.md)

## Project layout

| Path | What it is |
|---|---|
| `Build for Switch.bat`, `tools/setup/` | The one-command build players use (`build_for_switch.py`, `windows.ps1`; pins in `manifests/setup/pins.json`) |
| `docs/` | Architecture, graphics, Switch memory, workflow and history ([guide](README.md)) |
| `tools/` | Python tooling: translation pipeline, behavior models, graphics, checking, Switch builds ([guide](../tools/README.md)) |
| `runtime/` | Native C inside the port: Windows, Direct3D 9 (on OpenGL), sound, file and Switch services ([guide](../runtime/README.md)) |
| `diagnostics/` | Small Switch test programs used on real hardware ([guide](../diagnostics/README.md)) |
| `manifests/` | Checked-in data: run profiles, function lists, results measured on real Windows ([guide](../manifests/README.md)) |
| `tests/` | Automated tests, their C fixtures and test data ([guide](../tests/README.md)) |
| `game/`, `references/` | Your game files and external repositories; never modified (ignored by Git) |
| `build/`, `logs/` | Generated output, caches and test evidence (ignored by Git) |

## Game files

You must supply your own legally obtained, supported Windows game installation.
This repository contains no game executable, packages, artwork, audio, extracted
shaders, generated game translations or redistributable Windows DLLs. Do not open
issues or pull requests containing those files.

Private inputs belong in ignored `game/`; external dependencies in `references/`;
all generated sources, binaries, captures and caches in `build/`. Logs stay local.
The tools check the supported executable hash before using original addresses.

## Development

The current workflow uses Linux/WSL, Python, native C/C++ tools, SDL2/OpenGL and
ARM64/QEMU tooling. Switch builds additionally require the existing devkitPro
setup. `tools/setup/build_for_switch.py` (or `Build for Switch.bat` on Windows) sets all of it
up and builds the NRO in one command; some diagnostics still expect established local toolchains
and private verification evidence.

- [Building for the Switch (the player's guide)](../README.md)
- [Development and testing workflow](DEVELOPMENT_WORKFLOW.md)
- [Architecture](ARCHITECTURE.md)
- [Graphics](GRAPHICS.md)
- [Third-party dependencies and licensing limits](../THIRD_PARTY.md)

Python requirements are pinned in `requirements.txt` and
`requirements-recomp.txt`. Read the dependency notices before obtaining the
separate reference projects. Git clones do not contain the local ignored evidence
linked by historical engineering reports; regenerate it from authorized inputs.

Keep original logic statically recompiled, guest pointers 32-bit, and unsupported
contracts guarded. Preserve existing tests and never present synthetic test pixels
as an original game frame.

## License and credits

Project-owned source is available under the [MIT license](../LICENSE). Bundled
third-party shader code retains its upstream MIT license and attribution; see
[THIRD_PARTY.md](../THIRD_PARTY.md). External dependencies retain their own terms.
The project license grants no rights to Psychonauts or other original game data.
This project is not affiliated with or endorsed by the game's rights holders.
