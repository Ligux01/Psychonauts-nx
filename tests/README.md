# tests/

Run with `PYTHONPATH=.:build/recomp-deps python3 -m unittest discover -s tests -p 'test_*.py'`.

Test files stay in one flat folder because a test's ID includes its module path, and
Existing test IDs are kept. The filename prefix shows the area:

| Prefix | Area |
|---|---|
| `test_engine_*`, `test_startup_*`, `test_automatic_*`, `test_whole_game*` | Original game startup and the generation pipeline |
| `test_crt_*`, `test_guest_*` | C runtime and guest process behavior |
| `test_d3d9_*`, `test_d3dx_*`, `test_shader_*`, `test_window_*` | Graphics and windowing |
| `test_sh2_*`, `test_recomp*`, `test_real_*` | The recompiler backend and its output |
| `test_switch_*` | Switch artifact checks |

`recomp/` holds test programs only (`*_probe.*`, `*_host.c`, assembly fixtures); the
run-time code they exercise is in `runtime/`. `data/` holds results measured on real
Windows that only tests read.
