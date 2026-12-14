/* The in-process graphics host: window, OpenGL context, device targets, queries,
 * resources and shader stages (roadmap decision D5).
 *
 * The guest-side Direct3D objects in runtime/guest/ ask for host work through
 * numbered requests. They keep only the handles returned here, never a host
 * pointer or an OpenGL name. Every request returns 0 when it is refused.
 *
 * Built with PSYCH_D3D9_NO_GPU the same requests are checked and tracked but no
 * window or OpenGL call is made (replay and QEMU runs).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

enum {
    PSYCH_D9_OP_WINDOW_CREATE = 1,      /* a=width b=height title -> window id */
    PSYCH_D9_OP_WINDOW_ALIVE = 2,       /* -> window id */
    PSYCH_D9_OP_WINDOW_DESTROY = 3,     /* -> 1 */
    PSYCH_D9_OP_INPUT_COUNT = 4,        /* -> attached controllers + 1 */
    PSYCH_D9_OP_INPUT_FOCUS = 5,        /* -> (window has keyboard focus) + 1 */
    PSYCH_D9_OP_DEVICE_CREATE = 6,      /* a=width b=height -> window id */
    PSYCH_D9_OP_DEVICE_RELEASE = 7,     /* -> window id */
    PSYCH_D9_OP_QUERY_CREATE = 8,       /* -> query handle */
    PSYCH_D9_OP_QUERY_RELEASE = 9,      /* a=handle -> 1 */
    PSYCH_D9_OP_QUERY_SUPPORT = 10,     /* -> 2 when occlusion queries count, else 1 */
    PSYCH_D9_OP_TARGET_CREATE = 11,     /* a=width b=height -> resource handle */
    PSYCH_D9_OP_RESOURCE_RELEASE = 12,  /* a=handle -> 1 */
    PSYCH_D9_OP_L8_CREATE = 13,
    PSYCH_D9_OP_L8_SET = 14,            /* a=handle b=value -> 1 */
    PSYCH_D9_OP_ARGB_CREATE = 15,
    PSYCH_D9_OP_ARGB_SET = 16,          /* a=handle b=value -> 1 */
    PSYCH_D9_OP_L8_MIP_CREATE = 17,
    PSYCH_D9_OP_TEXTURE_UPLOAD = 18,    /* transfer: handle, level */
    PSYCH_D9_OP_CUBE_CREATE = 19,
    PSYCH_D9_OP_CUBE_UPLOAD = 20,       /* transfer: handle, face */
    PSYCH_D9_OP_BUFFER_CREATE = 21,     /* a=bytes b=kind (0..4) -> resource handle */
    PSYCH_D9_OP_BUFFER_UPLOAD = 22,     /* transfer: handle, offset */
    PSYCH_D9_OP_DXT1_CREATE = 23,       /* a=width b=height|levels<<16 */
    PSYCH_D9_OP_DXT5_CREATE = 24,
    PSYCH_D9_OP_ARGB_IMAGE_CREATE = 25,
    PSYCH_D9_OP_DXT3_CREATE = 26,
    PSYCH_D9_OP_DXT1_CUBE_CREATE = 27,
    PSYCH_D9_OP_DXT3_CUBE_CREATE = 28,
    PSYCH_D9_OP_DXT5_CUBE_CREATE = 29,
    PSYCH_D9_OP_SHADER_CREATE = 30,     /* transfer: bytecode -> shader handle */
    PSYCH_D9_OP_SHADER_RELEASE = 31,    /* a=handle -> window id */
    PSYCH_D9_OP_DEPTH_CREATE = 32,      /* a=width b=height|D3DFORMAT<<16 -> resource handle */
    /* Where drawing goes. a = render-target texture handle, or 0 for the back buffer.
     * b = depth-stencil handle, 0 for none, PSYCH_D9_DEVICE_DEPTH for the device's own. -> 1 */
    PSYCH_D9_OP_TARGETS_SET = 33,
    PSYCH_D9_OP_XRGB_IMAGE_CREATE = 34, /* a=width b=height|levels<<16 -> resource handle */
    PSYCH_D9_OP_QUERY_ISSUE = 35,       /* a=handle b=D3DISSUE flags -> 1 */
    PSYCH_D9_OP_ARGB_CUBE_CREATE = 36,  /* a=b=cube face edge length */
    PSYCH_D9_OP_V8U8_CREATE = 37       /* a=width b=height|levels<<16 */
};

#define PSYCH_D9_DEVICE_DEPTH 0xffffffffu

/* Largest payload each transfer accepts. */
#define PSYCH_D9_SHADER_BYTES 65536u
#define PSYCH_D9_CUBE_FACE_BYTES 262144u
#define PSYCH_D9_BUFFER_BYTES (1u << 20) /* includes the larger DrawPrimitiveUP staging buffer */
#define PSYCH_D9_TEXTURE_BYTES 16777216u

uint32_t psych_d9_host_request(unsigned op, uint32_t a, uint32_t b, const char *title);
/* Occlusion GetData: 1 ready, 0 pending, -1 for a host error.
 * The output is only written on success. Pass NULL to poll without reading a count. */
int psych_d9_host_query_data(uint32_t handle, uint32_t flush, uint32_t *samples);
uint32_t psych_d9_host_transfer(unsigned op, uint32_t handle, uint32_t part, const void *data, size_t size);

/* IDirect3DDevice9::Clear of one rectangle of the current targets, in target pixels with the
 * origin at the top left. flags: 1 colour, 2 depth, 4 stencil. color is a D3DCOLOR (ARGB).
 * Only the rectangle limits the clear, as in Direct3D: write masks do not. Returns 1.
 * Afterwards the scissor test is off and all write masks are on. The next draw
 * restores its own state. */
uint32_t psych_d9_host_clear(uint32_t flags, uint32_t color, float depth, uint32_t stencil,
                             uint32_t x, uint32_t y, uint32_t width, uint32_t height);

/* Everything one draw reads, copied from the device state the guest recorded.
 * Handles are graphics host handles (0 for none); values are Direct3D's own numbers. */
#define PSYCH_D9_DRAW_STREAMS 16u
#define PSYCH_D9_DRAW_SAMPLERS 16u
#define PSYCH_D9_DRAW_RENDER_STATES 210u
#define PSYCH_D9_DRAW_SAMPLER_STATES 14u
#define PSYCH_D9_DRAW_VS_CONSTANTS 256u
#define PSYCH_D9_DRAW_PS_CONSTANTS 32u
#define PSYCH_D9_DRAW_STAGES 8u
#define PSYCH_D9_DRAW_STAGE_STATES 33u
typedef struct {
    uint32_t primitive, start_vertex, primitive_count; /* D3DPRIMITIVETYPE; DrawPrimitive's arguments */
    /* DrawIndexedPrimitive: a 16-bit index buffer (0 for DrawPrimitive), the first index, the
     * base vertex added to every index, and the largest index the drawn range holds (the guest
     * reads them; the host checks the vertices they reach). start_vertex is unused then. */
    uint32_t index_buffer, start_index, max_index;
    int32_t base_vertex;
    uint32_t vertex_shader, pixel_shader;              /* shader stage handles */
    uint32_t elements;                                 /* declaration rows, without the end marker */
    uint8_t element[16][8];                            /* D3DVERTEXELEMENT9 */
    struct {
        uint32_t buffer, offset, stride;
    } stream[PSYCH_D9_DRAW_STREAMS];
    struct {
        uint32_t texture; /* resource handle */
        uint32_t state[PSYCH_D9_DRAW_SAMPLER_STATES];
    } sampler[PSYCH_D9_DRAW_SAMPLERS];
    uint32_t render_state[PSYCH_D9_DRAW_RENDER_STATES];
    uint32_t viewport[6]; /* D3DVIEWPORT9; MinZ and MaxZ are float bits */
    uint32_t scissor[4];  /* RECT */
    uint32_t vs_constants[PSYCH_D9_DRAW_VS_CONSTANTS][4]; /* float bits */
    uint32_t ps_constants[PSYCH_D9_DRAW_PS_CONSTANTS][4];
    uint32_t stage_state[PSYCH_D9_DRAW_STAGES][PSYCH_D9_DRAW_STAGE_STATES]; /* fixed function (d3d9_ffp.h) */
} PsychD9Draw;

/* IDirect3DDevice9::DrawPrimitive and DrawIndexedPrimitive on the current targets, with
 * programmable vertex and pixel shaders, or with neither (the fixed-function subset of d3d9_ffp.h). Returns 1, or 0 with the reason in psych_d9_host_error(): anything outside the
 * implemented subset (see the draw section of d3d9_host.c) is refused, never approximated. */
uint32_t psych_d9_host_draw(const PsychD9Draw *draw);

/* IDirect3DDevice9::StretchRect between colour targets: `source` and `dest` are render-target
 * texture handles, or 0 for the back buffer, and must differ. Rectangles are left, top, right,
 * bottom in target pixels, top row first, inside their targets and not empty. filter is
 * D3DTEXF_NONE (0), POINT (1) or LINEAR (2). Returns 1, or 0 when refused. */
uint32_t psych_d9_host_stretch(uint32_t source, const uint32_t source_rect[4], uint32_t dest, const uint32_t dest_rect[4],
                               uint32_t filter);

/* IDirect3DDevice9::Present of the whole back buffer to the window. Returns 1.
 * When the environment variable PSYNX_FRAME_DIR names a folder, the first presented frames
 * (16, or PSYNX_FRAME_LIMIT) are also written there as frame-NNNNNN.ppm, top row first. */
uint32_t psych_d9_host_present(void);
/* Frames presented so far. */
uint32_t psych_d9_host_frames(void);
/* 1 when the player asks to leave the program (d3d9_platform.h). */
int psych_d9_host_quit_requested(void);
/* The keyboard for DirectInput's GetDeviceState: state[DIK code] is 0x80 for a key held down.
 * PSYNX_INPUT_SCRIPT="PRESENT:DIK[:COUNT],..." replaces the real keyboard: key DIK (decimal or
 * 0x hex) is held for COUNT presents (default 3) from present PRESENT on, counted as the host
 * counts them (frame files, the present log). Scripted runs repeat exactly. */
void psych_d9_host_keyboard(uint8_t state[256]);
/* XInputGetState for user `index` (0..3): fills the 16-byte XINPUT_STATE (packet number, then
 * XINPUT_GAMEPAD) and returns 1 when a controller is connected there; 0 leaves it alone.
 * The packet number changes whenever the gamepad state does. PSYNX_PAD_SCRIPT replaces the
 * real controllers with one connected pad at index 0:
 * "PRESENT:BUTTONS[:COUNT[:LX[:LY[:RX[:RY]]]]],..." holds XInput buttons (0x hex or decimal) and
 * the sticks (decimal, Y up) for COUNT presents (default 3) from PRESENT on; an empty entry list ("-")
 * is a connected pad at rest. */
int psych_d9_host_pad(unsigned index, uint8_t state[16], int menu_cursor);
int psych_d9_host_pad_connected(unsigned index);
/* Default on Switch. Desktop can opt in with PSYNX_MENU_CURSOR=1. */
int psych_d9_host_menu_cursor_enabled(void);
/* PSYNX_AUTOPILOT="START:X,Z[,R];@N;X,Z[,R];..." (diagnosis, route finding in roadmap M7): from present START,
 * pad 0 walks the player through the waypoints (world X and Z), closed loop on the player position
 * the guest reports each present (psych_d9_host_player_position; the record is set by
 * PSYNX_AUTOPILOT_RECORD, runtime/guest/d3d9_frame_fixture.h). The left stick pushes forward and
 * the right stick turns the camera towards the waypoint, from the direction of the last 10
 * presents' motion. Blocked for 30 presents, it jumps (A) and strafes for 40; held still (within 8 units; a
 * message box), it presses B after 30 presents and then every 3,000. A waypoint counts as reached within R units (default 150), slowing
 * down within 600; one of radius 60 or less is an item: it stands and presses Y (pull up) for 90
 * presents. "@N" rests (sticks still) until present N, for keyboard steps in between. After the
 * last one the sticks are released. Decisions depend only on guest state, so a run stays repeatable. Logs
 * "autopilot P: ..." every 100 presents. */
void psych_d9_host_player_position(float x, float y, float z);
int psych_d9_host_autopilot_active(void);
/* DirectInput's buffered mouse in the c_dfDIMouse layout: up to `capacity` events (offset, data)
 * since the last call, oldest first: X (offset 0) and Y (4) motion as signed deltas, buttons
 * (12 + n) as 0x80 pressed and 0 released. Events past `capacity` wait for the next call.
 * PSYNX_MOUSE_SCRIPT="PRESENT:DX:DY[:BUTTONS[:COUNT]],..." replaces the real mouse: from present
 * PRESENT for COUNT presents (default 1) each call moves by DX, DY and holds BUTTONS. */
uint32_t psych_d9_host_mouse(uint32_t events[][2], uint32_t capacity, int menu_cursor);

/* The calling thread is about to hand its turn to another game thread: give up the
 * OpenGL context so the next thread that needs it can take it. */
void psych_d9_host_thread_leave(void);

/* Why the last request was refused. */
const char *psych_d9_host_error(void);
