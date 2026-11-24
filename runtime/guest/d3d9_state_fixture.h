/* IDirect3DDevice9 state: what the game sets between draws.
 *
 * These calls only record state, as Direct3D does; nothing reaches OpenGL here. A draw
 * reads this state and applies it (not implemented yet). Objects the game binds (textures,
 * shaders, buffers, declarations) are remembered by their row in the issued-object table;
 * a draw must check they are still alive.
 *
 * Default values are the ones the Direct3D 9 documentation gives for a device with an
 * automatic depth-stencil surface. They have not been measured on Windows.
 *
 * Requests that Windows would refuse with an HRESULT that has not been measured stop the
 * run instead of guessing: unknown state numbers, out-of-range stages, constants outside
 * the register banks, a viewport outside the render target, unbalanced BeginScene/EndScene.
 *
 * Included only in whole-game builds, after d3d9_surface_fixture.h.
 */
#define CPP_STATE_SLOT(token) (((token) & 0xffffu) / 4u)
enum {
    CPP_SLOT_BEGIN_SCENE = 41,
    CPP_SLOT_END_SCENE = 42,
    CPP_SLOT_SET_VIEWPORT = 47,
    CPP_SLOT_GET_VIEWPORT = 48,
    CPP_SLOT_SET_RENDER_STATE = 57,
    CPP_SLOT_GET_RENDER_STATE = 58,
    CPP_SLOT_SET_TEXTURE = 65,
    CPP_SLOT_SET_TEXTURE_STAGE_STATE = 67,
    CPP_SLOT_SET_SAMPLER_STATE = 69,
    CPP_SLOT_SET_SCISSOR_RECT = 75,
    CPP_SLOT_GET_SCISSOR_RECT = 76,
    CPP_SLOT_SET_VERTEX_DECLARATION = 87,
    CPP_SLOT_SET_FVF = 89,
    CPP_SLOT_SET_VERTEX_SHADER = 92,
    CPP_SLOT_SET_VERTEX_SHADER_CONSTANT_F = 94,
    CPP_SLOT_SET_STREAM_SOURCE = 100,
    CPP_SLOT_SET_INDICES = 104,
    CPP_SLOT_SET_PIXEL_SHADER = 107,
    CPP_SLOT_SET_PIXEL_SHADER_CONSTANT_F = 109
};

#define CPP_RENDER_STATES 210u    /* D3DRS_BLENDOPALPHA is 209 */
#define CPP_SAMPLERS 20u          /* 0 to 15, the displacement map sampler, four vertex samplers */
#define CPP_SAMPLER_STATES 14u    /* D3DSAMP_DMAPOFFSET is 13 */
#define CPP_STAGES 8u
#define CPP_STAGE_STATES 33u      /* D3DTSS_CONSTANT is 32 */
#define CPP_VERTEX_CONSTANTS 256u /* MaxVertexShaderConst */
#define CPP_PIXEL_CONSTANTS 224u  /* what the Direct3D 9 runtime stores for pixel shaders */
#define CPP_STREAMS 16u
#define CPP_ONE 0x3f800000u       /* 1.0f */

static int cpp_state_ready;
static int cpp_in_scene;
static uint32_t cpp_render_state[CPP_RENDER_STATES];
static uint32_t cpp_sampler_state[CPP_SAMPLERS][CPP_SAMPLER_STATES];
static uint32_t cpp_stage_state[CPP_STAGES][CPP_STAGE_STATES];
static int cpp_bound_texture[CPP_SAMPLERS]; /* row of a texture or cube texture, -1 for none */
static int cpp_bound_declaration = -1;
static uint32_t cpp_bound_fvf;
static int cpp_bound_vertex_shader = -1;
static int cpp_bound_pixel_shader = -1;
static uint32_t cpp_vertex_constants[CPP_VERTEX_CONSTANTS][4]; /* float bits */
static uint32_t cpp_pixel_constants[CPP_PIXEL_CONSTANTS][4];
static struct {
    int buffer; /* row of a vertex buffer, -1 for none */
    uint32_t offset;
    uint32_t stride;
} cpp_stream[CPP_STREAMS];
static int cpp_bound_indices = -1;

/* Documented defaults of a new device. */
static void cpp_state_defaults(void) {
    static const uint32_t render[][2] = {
        {7, 1},  {8, 3},  {9, 2},  {14, 1}, {16, 1}, {19, 2}, {20, 1}, {22, 3}, {23, 4}, {25, 8},
        {37, CPP_ONE}, {38, CPP_ONE}, {53, 1}, {54, 1}, {55, 1}, {56, 8}, {58, 0xffffffffu}, {59, 0xffffffffu},
        {60, 0xffffffffu}, {136, 1}, {137, 1}, {141, 1}, {142, 1}, {145, 1}, {146, 2},
        {154, CPP_ONE}, {155, CPP_ONE}, {158, CPP_ONE}, {161, 1}, {162, 0xffffffffu}, {166, 0x42800000u /* 64.0f */},
        {168, 0xf}, {171, 1}, {172, 3}, {173, 1}, {178, CPP_ONE}, {179, CPP_ONE}, {182, CPP_ONE},
        {186, 1}, {187, 1}, {188, 1}, {189, 8}, {190, 0xf}, {191, 0xf}, {192, 0xf}, {193, 0xffffffffu},
        {207, 2}, {208, 1}, {209, 1}};
    memset(cpp_render_state, 0, sizeof cpp_render_state);
    for (unsigned i = 0; i < sizeof render / sizeof *render; i++) cpp_render_state[render[i][0]] = render[i][1];
    memset(cpp_sampler_state, 0, sizeof cpp_sampler_state);
    for (unsigned i = 0; i < CPP_SAMPLERS; i++) {
        cpp_sampler_state[i][1] = 1; /* ADDRESSU, V, W: wrap */
        cpp_sampler_state[i][2] = 1;
        cpp_sampler_state[i][3] = 1;
        cpp_sampler_state[i][5] = 1; /* MAGFILTER, MINFILTER: point */
        cpp_sampler_state[i][6] = 1;
        cpp_sampler_state[i][10] = 1; /* MAXANISOTROPY */
        cpp_bound_texture[i] = -1;
    }
    memset(cpp_stage_state, 0, sizeof cpp_stage_state);
    for (unsigned i = 0; i < CPP_STAGES; i++) {
        cpp_stage_state[i][1] = i ? 1u : 4u; /* COLOROP: modulate on stage 0, else disabled */
        cpp_stage_state[i][2] = 2;           /* COLORARG1: texture */
        cpp_stage_state[i][3] = 1;           /* COLORARG2: current */
        cpp_stage_state[i][4] = i ? 1u : 2u; /* ALPHAOP: select arg 1 on stage 0, else disabled */
        cpp_stage_state[i][5] = 2;
        cpp_stage_state[i][6] = 1;
        cpp_stage_state[i][11] = i; /* TEXCOORDINDEX */
        cpp_stage_state[i][26] = 1; /* COLORARG0, ALPHAARG0, RESULTARG: current */
        cpp_stage_state[i][27] = 1;
        cpp_stage_state[i][28] = 1;
    }
    for (unsigned i = 0; i < CPP_STREAMS; i++) cpp_stream[i].buffer = -1;
    cpp_state_ready = 1;
}

/* Index of a sampler number, or -1: 0 to 15, D3DDMAPSAMPLER (256), D3DVERTEXTEXTURESAMPLER0 to 3. */
static int cpp_sampler_index(uint32_t sampler) {
    if (sampler < 16u) return (int)sampler;
    if (sampler >= 256u && sampler <= 260u) return (int)(sampler - 240u);
    return -1;
}

/* Row of an object of one of two kinds created by this device, -1 for a NULL pointer.
 * Anything else stops the run. */
static int cpp_state_object(uint32_t object, unsigned kind, unsigned other_kind, const int *parents,
                            const int *other_parents, int device, uint32_t site) {
    if (!object) return -1;
    const int n = cpp_di_owner(object);
    if (n < 0) cpp_device_stop(site);
    const unsigned actual = cpp_di_issued[n].kind;
    if (actual == kind && parents[n] == device) return n;
    if (other_parents && actual == other_kind && other_parents[n] == device) return n;
    cpp_device_stop(site);
    return -1;
}

static void cpp_set_viewport(uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp, address = MEM32(sp + 4);
    if (!process_access(address, 24, 1)) cpp_device_stop(site);
    uint32_t viewport[6];
    float near_z, far_z;
    memcpy(viewport, (const void *)XBOX_PTR(address), sizeof viewport);
    memcpy(&near_z, &viewport[4], sizeof near_z);
    memcpy(&far_z, &viewport[5], sizeof far_z);
    /* Inside the render target, with depths in 0 to 1. */
    uint32_t width = 640u, height = 480u;
    if (cpp_target_color != CPP_TARGET_BACK_BUFFER) {
        const int texture = cpp_level_surface_texture[cpp_target_color];
        width = cpp_texture_width[texture];
        height = cpp_texture_height[texture];
    }
    if ((uint64_t)viewport[0] + viewport[2] > width || (uint64_t)viewport[1] + viewport[3] > height ||
        !(near_z >= 0.0f && near_z <= 1.0f) || !(far_z >= 0.0f && far_z <= 1.0f))
        cpp_device_stop(site);
    memcpy(cpp_device_viewport, viewport, sizeof viewport);
    cpp_di_return(ret, token, 2, 0);
}

static void cpp_set_constants(uint32_t (*bank)[4], uint32_t registers, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp, start = MEM32(sp + 4), data = MEM32(sp + 8), count = MEM32(sp + 12);
    if (start > registers || count > registers - start || (count && !process_access(data, 16u * count, 1)))
        cpp_device_stop(site);
    if (count) memcpy(bank[start], (const void *)XBOX_PTR(data), 16u * count);
    cpp_di_return(ret, token, 4, 0);
}

/* Shader constants set for D3DX (d3dx_constant_table_fixture.h), as the device's own setters do. */
static void cpp_d3dx_shader_constants(int pixel, uint32_t start, uint32_t data, uint32_t count, uint32_t site) {
    uint32_t (*bank)[4] = pixel ? cpp_pixel_constants : cpp_vertex_constants;
    const uint32_t registers = pixel ? CPP_PIXEL_CONSTANTS : CPP_VERTEX_CONSTANTS;
    if (start > registers || count > registers - start || (count && !process_access(data, 16u * count, 1)))
        cpp_device_stop(site);
    if (count) memcpy(bank[start], (const void *)XBOX_PTR(data), 16u * count);
}

/* One state method; `device` is the device's row and the arguments are readable. */
static void cpp_state_method(int device, unsigned slot, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    const uint32_t a = MEM32(sp + 4), b = MEM32(sp + 8), c = MEM32(sp + 12), d = MEM32(sp + 16);
    int index;
    switch (slot) {
    case CPP_SLOT_BEGIN_SCENE:
        if (cpp_in_scene) cpp_device_stop(site);
        cpp_in_scene = 1;
        cpp_di_return(ret, token, 1, 0);
        return;
    case CPP_SLOT_END_SCENE:
        if (!cpp_in_scene) cpp_device_stop(site);
        cpp_in_scene = 0;
        cpp_di_return(ret, token, 1, 0);
        return;
    case CPP_SLOT_SET_VIEWPORT:
        cpp_set_viewport(site, ret, token);
        return;
    case CPP_SLOT_GET_VIEWPORT:
        if (!process_access(a, 24, 3)) cpp_device_stop(site);
        memcpy((void *)XBOX_PTR(a), cpp_device_viewport, 24);
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_SET_RENDER_STATE:
        if (a < 7u || a >= CPP_RENDER_STATES) cpp_device_stop(site);
        cpp_render_state[a] = b;
        cpp_di_return(ret, token, 3, 0);
        return;
    case CPP_SLOT_GET_RENDER_STATE:
        if (a < 7u || a >= CPP_RENDER_STATES || !process_access(b, 4, 3)) cpp_device_stop(site);
        MEM32(b) = cpp_render_state[a];
        cpp_di_return(ret, token, 3, 0);
        return;
    case CPP_SLOT_SET_TEXTURE:
        index = cpp_sampler_index(a);
        if (index < 0) cpp_device_stop(site);
        cpp_bound_texture[index] = cpp_state_object(b, 10, 11, cpp_texture_parent, cpp_cube_parent, device, site);
        cpp_resource_sweep();
        cpp_di_return(ret, token, 3, 0);
        return;
    case CPP_SLOT_SET_TEXTURE_STAGE_STATE:
        if (a >= CPP_STAGES || !b || b >= CPP_STAGE_STATES) cpp_device_stop(site);
        cpp_stage_state[a][b] = c;
        cpp_di_return(ret, token, 4, 0);
        return;
    case CPP_SLOT_SET_SAMPLER_STATE:
        index = cpp_sampler_index(a);
        if (index < 0 || !b || b >= CPP_SAMPLER_STATES) cpp_device_stop(site);
        cpp_sampler_state[index][b] = c;
        cpp_di_return(ret, token, 4, 0);
        return;
    case CPP_SLOT_SET_SCISSOR_RECT:
        if (!process_access(a, 16, 1)) cpp_device_stop(site);
        memcpy(cpp_device_scissor, (const void *)XBOX_PTR(a), 16);
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_GET_SCISSOR_RECT:
        if (!process_access(a, 16, 3)) cpp_device_stop(site);
        memcpy((void *)XBOX_PTR(a), cpp_device_scissor, 16);
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_SET_VERTEX_DECLARATION:
        cpp_bound_declaration = cpp_state_object(a, 16, 0, cpp_decl_parent, NULL, device, site);
        cpp_bound_fvf = 0;
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_SET_FVF:
        /* An FVF code replaces the declaration; 0 leaves it alone. */
        if (a) {
            cpp_bound_fvf = a;
            cpp_bound_declaration = -1;
        }
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_SET_VERTEX_SHADER:
        cpp_bound_vertex_shader = cpp_state_object(a, 17, 0, cpp_shader_parent, NULL, device, site);
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_SET_PIXEL_SHADER:
        cpp_bound_pixel_shader = cpp_state_object(a, 18, 0, cpp_shader_parent, NULL, device, site);
        cpp_di_return(ret, token, 2, 0);
        return;
    case CPP_SLOT_SET_VERTEX_SHADER_CONSTANT_F:
        cpp_set_constants(cpp_vertex_constants, CPP_VERTEX_CONSTANTS, site, ret, token);
        return;
    case CPP_SLOT_SET_PIXEL_SHADER_CONSTANT_F:
        cpp_set_constants(cpp_pixel_constants, CPP_PIXEL_CONSTANTS, site, ret, token);
        return;
    case CPP_SLOT_SET_STREAM_SOURCE:
        if (a >= CPP_STREAMS) cpp_device_stop(site);
        cpp_stream[a].buffer = cpp_state_object(b, 13, 0, cpp_buffer_parent, NULL, device, site);
        cpp_stream[a].offset = c;
        cpp_stream[a].stride = d;
        cpp_resource_sweep();
        cpp_di_return(ret, token, 5, 0);
        return;
    case CPP_SLOT_SET_INDICES:
        cpp_bound_indices = cpp_state_object(a, 14, 0, cpp_buffer_parent, NULL, device, site);
        cpp_resource_sweep();
        cpp_di_return(ret, token, 2, 0);
        return;
    default:
        cpp_device_stop(site);
    }
}

/* The first bytes of stream 0's vertex data, as 32-bit words. */
static int cpp_bound_stream_dump(FILE *out) {
    const int row = cpp_stream[0].buffer;
    if (row < 0 || !process_access(cpp_buffer_storage[row], cpp_buffer_size[row], 1)) return 0;
    fprintf(out, "  stream 0 data:");
    for (uint32_t i = 0; i + 4u <= cpp_buffer_size[row] && i < 96u; i += 4u) fprintf(out, " %08X", MEM32(cpp_buffer_storage[row] + i));
    return 1;
}

/* Prints what a draw would use, for a draw the runtime cannot do yet. */
static void cpp_state_report(FILE *out) {
    if (!cpp_state_ready) cpp_state_defaults();
    fprintf(out, "draw state: declaration row %d, fvf %08X, vertex shader row %d, pixel shader row %d, indices row %d\n",
            cpp_bound_declaration, cpp_bound_fvf, cpp_bound_vertex_shader, cpp_bound_pixel_shader, cpp_bound_indices);
    for (unsigned i = 0; i < CPP_STREAMS; i++) {
        if (cpp_stream[i].buffer >= 0)
            fprintf(out, "  stream %u: buffer row %d (%u bytes, fvf %08X, usage %X), offset %u, stride %u\n", i, cpp_stream[i].buffer,
                    cpp_buffer_size[cpp_stream[i].buffer], cpp_buffer_fvf[cpp_stream[i].buffer],
                    cpp_buffer_usage[cpp_stream[i].buffer], cpp_stream[i].offset, cpp_stream[i].stride);
    }
    for (unsigned i = 0; i < CPP_SAMPLERS; i++) {
        if (cpp_bound_texture[i] >= 0) {
            const int row = cpp_bound_texture[i];
            fprintf(out, "  sampler %u: object row %d kind %u", i, row, cpp_di_issued[row].kind);
            if (cpp_di_issued[row].kind == 10u)
                fprintf(out, " %ux%u format %u usage %X levels %u", cpp_texture_width[row], cpp_texture_height[row],
                        cpp_texture_managed[row], cpp_texture_usage[row], cpp_texture_levels[row]);
            fprintf(out, "; address %u,%u filter mag %u min %u mip %u\n", cpp_sampler_state[i][1], cpp_sampler_state[i][2],
                    cpp_sampler_state[i][5], cpp_sampler_state[i][6], cpp_sampler_state[i][7]);
        }
    }
    fprintf(out, "  render states (number=value, those set to non-zero):");
    for (unsigned i = 7; i < CPP_RENDER_STATES; i++) {
        if (cpp_render_state[i]) fprintf(out, " %u=%X", i, cpp_render_state[i]);
    }
    fprintf(out, "\n  stage 0: colorop %u arg1 %u arg2 %u alphaop %u arg1 %u arg2 %u; stage 1 colorop %u\n", cpp_stage_state[0][1],
            cpp_stage_state[0][2], cpp_stage_state[0][3], cpp_stage_state[0][4], cpp_stage_state[0][5], cpp_stage_state[0][6],
            cpp_stage_state[1][1]);
    fprintf(out, "  viewport %u,%u %ux%u; target row %d, depth row %d; in scene %d\n", cpp_device_viewport[0], cpp_device_viewport[1],
            cpp_device_viewport[2], cpp_device_viewport[3], cpp_target_color, cpp_target_depth, cpp_in_scene);
    if (cpp_bound_declaration >= 0) {
        const int row = cpp_bound_declaration;
        fprintf(out, "  declaration (stream offset type method usage index):");
        for (uint32_t i = 0; i < cpp_decl_count[row]; i++) {
            const uint8_t *e = cpp_decl_elements[row] + 8u * i;
            fprintf(out, " (%u %u %u %u %u %u)", e[0] | (e[1] << 8), e[2] | (e[3] << 8), e[4], e[5], e[6], e[7]);
        }
        fputc('\n', out);
    }
    /* The bound shaders' bytecode, beside the report, for translating by hand. */
    const char *folder = getenv("PSYCHONAUTS_RECORD_DIR");
    for (int stage = 0; folder && stage < 2; stage++) {
        const int row = stage ? cpp_bound_pixel_shader : cpp_bound_vertex_shader;
        char path[4096];
        if (row < 0 || !cpp_shader_code[row]) continue;
        if (snprintf(path, sizeof path, "%s/d3d9-refused-%s.bin", folder, stage ? "ps" : "vs") >= (int)sizeof path) continue;
        FILE *file = fopen(path, "wb");
        if (!file) continue;
        fwrite(cpp_shader_code[row], 1, cpp_shader_size[row], file);
        fclose(file);
    }
    if (cpp_bound_stream_dump(out)) fputc('\n', out);
    if (cpp_bound_declaration >= 0 || cpp_bound_vertex_shader >= 0) {
        fprintf(out, "  vertex constants c0..c7:");
        for (unsigned i = 0; i < 8; i++) {
            float value[4];
            memcpy(value, cpp_vertex_constants[i], sizeof value);
            fprintf(out, " (%g %g %g %g)", value[0], value[1], value[2], value[3]);
        }
        fputc('\n', out);
    }
}

/* Returns 1 when the token was a device state method and has been answered. */
static int cpp_d3d9_state_call(uint32_t site, uint32_t ret, uint32_t token) {
    if ((token & 0xffff0003u) != 0xfd180000u) return 0;
    const unsigned slot = CPP_STATE_SLOT(token);
    switch (slot) {
    case CPP_SLOT_BEGIN_SCENE: case CPP_SLOT_END_SCENE: case CPP_SLOT_SET_VIEWPORT: case CPP_SLOT_GET_VIEWPORT:
    case CPP_SLOT_SET_RENDER_STATE: case CPP_SLOT_GET_RENDER_STATE: case CPP_SLOT_SET_TEXTURE:
    case CPP_SLOT_SET_TEXTURE_STAGE_STATE: case CPP_SLOT_SET_SAMPLER_STATE: case CPP_SLOT_SET_SCISSOR_RECT:
    case CPP_SLOT_GET_SCISSOR_RECT: case CPP_SLOT_SET_VERTEX_DECLARATION: case CPP_SLOT_SET_FVF:
    case CPP_SLOT_SET_VERTEX_SHADER: case CPP_SLOT_SET_VERTEX_SHADER_CONSTANT_F: case CPP_SLOT_SET_STREAM_SOURCE:
    case CPP_SLOT_SET_INDICES: case CPP_SLOT_SET_PIXEL_SHADER: case CPP_SLOT_SET_PIXEL_SHADER_CONSTANT_F:
        break;
    default:
        return 0;
    }
    pthread_mutex_lock(&cpp_device_lock);
    const uint32_t sp = g_esp;
    /* The widest of these methods has four arguments after `this`. */
    if (!process_access(sp - 4, 8, 3) || !process_access(sp, 20, 1)) cpp_device_stop(site);
    const int n = cpp_di_owner(MEM32(sp));
    if (n < 0 || cpp_di_issued[n].kind != 8u || MEM32(cpp_di_issued[n].vtable + 4u * slot) != token) cpp_device_stop(site);
    if (!cpp_state_ready) cpp_state_defaults();
    cpp_state_method(n, slot, site, ret, token);
    pthread_mutex_unlock(&cpp_device_lock);
    return 1;
}
