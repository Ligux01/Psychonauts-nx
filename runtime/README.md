# runtime/

Native C that ships inside the port. Anything here must build for desktop x86-64,
ARM64 Linux and the Switch, and must never store a host pointer in game memory.

| Folder | What it does |
|---|---|
| `guest/` | The guest environment the game runs in: the game program (`sh2_calls_host.c` with `game_loader.h`), memory, turn-taking threads (`guest_threads.h`), `setjmp`/`longjmp` (`nonlocal_jump.h`), and the Windows, C library, COM, DirectInput, Direct3D and D3DX functions the game calls. Also record mode for replay checking (`record_fixture.h`). |
| `crt/` | C library functions written as standalone modules, such as `sscanf` (`guest_scanf.c`), each checked against measurements from the real Microsoft library. |
| `d3d9/` | Direct3D 9 on OpenGL. The graphics host (`d3d9_host.c`): window and context (`d3d9_platform_sdl.c`, or `d3d9_platform_none.c` without a GPU), back buffer, occlusion queries, shader stages (`d3d9_shader_glsl.cpp`). The resource core (`d3d9_resources.c`): textures, vertex and index buffers. Also the mipmap box filter, vertex declaration and render-target layouts. |

`guest/` still carries the names it had as test fixtures (`*_fixture.h`) and is
configured by the start-up profile through generated headers. The game program links
the graphics host in `d3d9/` (decision D5). The older test harness still reaches a Python
copy of it (`tools/graphics/`) over a socket; that copy goes when its tests are ported.
