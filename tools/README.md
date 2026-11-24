# tools/

Python and shell tooling for the port. Run from the repository root with
`PYTHONPATH=.:build/recomp-deps`.

| Folder | What it does |
|---|---|
| `pipeline/` | Turns the original executable into generated C: PE inspection, function discovery, worklists, manifests, whole-game regeneration. |
| `contracts/` | Independent models of Windows, C runtime, start-up and sound behavior. The x86 reference (Unicorn) uses them to check native execution. |
| `graphics/` | Direct3D 9, D3DX and window behavior, the GL host, and `shaders/` (the SM2 translator and `ps_1_1` upgrade). |
| `validation/` | Runs and compares builds: native against original x86, regression runs, `verify_integrity.py`. |
| `switch/` | Builds and checks Nintendo Switch artifacts (NROs, preflight checks). |
| `windows/` | Measures real Windows DLL behavior through WSL. Output lands in `manifests/windows/`. |
| `frontier/` | Day-to-day progress: `pilot.py` runs the game to the next unimplemented call; `verify.py` runs the eight-way comparison. |

`pilot.py` and `verify.py` are scripts. Run them directly; importing them is refused.
