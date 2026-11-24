# Graphics

Current state of Direct3D 9 support and the path to the first frame.
Shader details are in `tools/graphics/shaders/SUPPORT.md`.

## What the game uses

- `Direct3DCreate9` and 15 functions from `d3dx9_40.dll`: matrix and quaternion
  math, `D3DXCreateBuffer`, `D3DXGetShaderConstantTable`, `D3DXFilterTexture`,
  `D3DXAssembleShader`, `D3DXCompileShader`, `D3DXSaveSurfaceToFileA`.
- It refuses to start below pixel shader 2.0.
- 514 shaders reached so far, shader model 2 plus older `ps_1_1` ones.

## What works today (desktop only)

| Area | State |
|---|---|
| Direct3D object, adapter identity, capabilities, display modes | Works |
| Device creation on a real OpenGL context | Works, in a separate Python process |
| Occlusion query, gamma ramp (no-capability path) | Works |
| Textures: L8, ARGB, DXT1/3/5, cube, explicit or full mip chains, render target | Create, lock, upload work; checked by reading pixels back from the GPU |
| Vertex and index buffers, managed and dynamic | Create, lock, upload work |
| Vertex declarations | Work |
| Vertex and pixel shader creation | 514 original shaders translate, compile and link in the native run; eight-way agreement so far ends at the first `ps_1_1` shader |
| D3DX matrix, vector, constant table, buffer functions | Match the real DLL on measured inputs |
| Render state, stream binding, draw calls, clear, present | **Not implemented** |

## Where the code is

| Code | Language | Runs on Switch? |
|---|---|---|
| `runtime/d3d9/` resource core: textures, buffers, box filter, layouts | C | Builds for ARM64; not yet wired to Horizon |
| `tools/graphics/shaders/` shader front end and GLSL generator | C++ | Not yet built for Switch |
| `tools/graphics/d3d9_*.py`, `window_host.py` device, shaders, window | Python, separate process | **No** |
| `runtime/guest/d3d9_*_fixture.h` guest-side COM objects and call bridges | C | Rejects graphics calls when built for Switch |

Roadmap decision D5: all of it becomes native C in `runtime/d3d9/`, in-process,
before any draw code is written.

## Shader support in short

Supported: `vs_2_0` and `ps_2_0` arithmetic, swizzles, write masks, saturation,
2D sampling, static flow control in vertex shaders one level deep (call, if,
loop, rep), and `ps_1_1` rewritten to `ps_2_0`. 55 test shaders were compared
pixel for pixel with real Windows.

Known gaps:

- `texbem` shaders read their bump matrix from constants `c24+stage`. The draw
  path must load those from the texture-stage state, or they draw wrongly.
- Cube-map, volume and depth sampling are not implemented.
- Nested or dynamic flow control, shader model 3 and multiple render targets are
  rejected.
- Rasterization rules (viewport, depth range, pixel centres) are covered only by
  the authored test cases.

Reported capabilities stay at zero by default. The `sm2-core-desktop-v1` profile
that lets the game start is refused when building for Switch until the Switch
path is real.

## What counts as the first frame

In order, each needing the one before:

1. Start-up reaches the render loop with no stop.
2. A draw call issued by original game code, with its real buffers, shaders and
   state, is accepted with no OpenGL error and changes the framebuffer.
3. That image is presented on desktop and matches a frame captured from the game
   on Windows (roadmap M3).
4. The same image is presented on a physical Switch, with a photo or capture,
   SD logs and matching build hashes (roadmap M4).

A clear colour, a test triangle, an uploaded texture, or a built NRO is not a
frame.
