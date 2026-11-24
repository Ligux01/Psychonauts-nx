# diagnostics/

Small Nintendo Switch programs (NRO sources) used to test one thing at a time on
real hardware. They are built by the scripts in `tools/switch/`. None of them is
the game.

| Folder | What it tests | Hardware result |
|---|---|---|
| `switch_smoke/` | Six translated functions run correctly | Passed |
| `switch_startup/` | Game memory mapping and the original C runtime start-up | Passed (Phase 21) |
| `switch_application/` | Start-up through window creation, with display hand-over | Ran; a crash after the pass result led to the shutdown work (Phase 22) |
| `switch_engine/` | Engine start-up, log only | Versions 24 A/B shut down cleanly; 25b not run |
| `switch_display_probe/` | SDL window ownership with no game code | Ran; crash reports analysed in Phase 23 |
| `switch_lifecycle_probe/` | Start and stop of the display stack | Shut down cleanly (Phase 24, confirmed by the owner) |

