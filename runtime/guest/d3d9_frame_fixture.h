/* IDirect3DDevice9 calls that put pixels on the current targets or on the screen. So far:
 * Clear, DrawPrimitive, DrawIndexedPrimitive, DrawPrimitiveUP, StretchRect and Present.
 *
 * Included only in whole-game builds, after d3d9_surface_fixture.h and d3d9_state_fixture.h
 * (the current targets, viewport and scene flag live there). Needs the in-process graphics host; without it every call stops.
 */
#define CPP_D3D9_PRESENT 0xfd180044u /* IDirect3DDevice9 slot 17 */
#define CPP_D3D9_CLEAR 0xfd1800acu   /* IDirect3DDevice9 slot 43 */
#define CPP_D3D9_DRAW_PRIMITIVE 0xfd180144u /* IDirect3DDevice9 slot 81 */
#define CPP_D3D9_DRAW_INDEXED 0xfd180148u   /* IDirect3DDevice9 slot 82 */
#define CPP_D3D9_DRAW_UP 0xfd18014cu        /* IDirect3DDevice9 slot 83, DrawPrimitiveUP */
#define CPP_D3D9_STRETCH_RECT 0xfd180088u   /* IDirect3DDevice9 slot 34 */

/* The part of the rectangle (x1, y1, x2, y2) inside the viewport. Returns 0 when empty. */
static int cpp_clip_to_viewport(int64_t x1, int64_t y1, int64_t x2, int64_t y2, uint32_t out[4]) {
    const int64_t left = cpp_device_viewport[0], top = cpp_device_viewport[1];
    const int64_t right = left + cpp_device_viewport[2], bottom = top + cpp_device_viewport[3];
    if (x1 < left) x1 = left;
    if (y1 < top) y1 = top;
    if (x2 > right) x2 = right;
    if (y2 > bottom) y2 = bottom;
    if (x2 <= x1 || y2 <= y1) return 0;
    out[0] = (uint32_t)x1;
    out[1] = (uint32_t)y1;
    out[2] = (uint32_t)(x2 - x1);
    out[3] = (uint32_t)(y2 - y1);
    return 1;
}

/* Clear(Count, pRects, Flags, Color, Z, Stencil). With no rectangles the whole viewport is
 * cleared; otherwise each rectangle, limited to the viewport. */
static void cpp_device_clear(uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 28, 1))
        cpp_device_stop(site);
    const uint32_t count = MEM32(sp + 4), rects = MEM32(sp + 8), flags = MEM32(sp + 12);
    const uint32_t color = MEM32(sp + 16), stencil = MEM32(sp + 24);
    float depth;
    memcpy(&depth, (const void *)XBOX_PTR(sp + 20), sizeof depth);
    /* Stop on unmeasured inputs before checking the depth-stencil binding. */
    if ((count != 0) != (rects != 0) || !flags || (flags & ~7u) || count > 1024u ||
        !(depth >= 0.0f && depth <= 1.0f) ||
        (count && !process_access(rects, 16u * count, 1)))
        cpp_device_stop(site);
    /* D3D9 rejects the entire call when a requested plane is missing.
     * The device's implicit surface has stencil. Explicit surfaces can be depth-only. */
    if (((flags & 6u) && cpp_target_depth == CPP_TARGET_NO_DEPTH) ||
        ((flags & 4u) && cpp_target_depth >= 0 && cpp_plain_surface_desc[cpp_target_depth][0] != 75u)) {
        cpp_di_return(ret, token, 7, 0x8876086cu); /* D3DERR_INVALIDCALL */
        return;
    }
#ifdef PSYCH_D3D9_NATIVE
    for (uint32_t i = 0; i < (count ? count : 1u); i++) {
        uint32_t area[4];
        int inside;
        if (count) {
            const uint32_t rect = rects + 16u * i;
            inside = cpp_clip_to_viewport((int32_t)MEM32(rect), (int32_t)MEM32(rect + 4), (int32_t)MEM32(rect + 8),
                                          (int32_t)MEM32(rect + 12), area);
        } else {
            inside = cpp_clip_to_viewport(INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX, area);
        }
        if (inside && !psych_d9_host_clear(flags, color, depth, stencil, area[0], area[1], area[2], area[3]))
            cpp_device_stop(site);
    }
#else
    cpp_device_stop(site);
#endif
    cpp_di_return(ret, token, 7, 0);
}

/* DrawPrimitive(PrimitiveType, StartVertex, PrimitiveCount) and DrawIndexedPrimitive(Type,
 * BaseVertexIndex, MinVertexIndex, NumVertices, StartIndex, PrimitiveCount) with the recorded
 * state. For an indexed draw the indices are read here, from the index buffer's guest copy, so
 * that the host can check every vertex they reach; MinVertexIndex and NumVertices are only
 * hints in Direct3D and are not used.
 * The graphics host checks the state and draws, or refuses what it does not implement
 * (runtime/d3d9/d3d9_host.c, drawing). Stopped here, because the HRESULTs are not measured:
 * a draw outside BeginScene/EndScene, a fixed-function vertex format (FVF) instead of a
 * declaration, a declaration of more than 16 elements, a locked or index buffer as a stream,
 * and objects released since they were bound. */
/* indexed: DrawIndexedPrimitive; up: DrawPrimitiveUP(type, count, vertices, stride), whose
 * vertices are copied into a host buffer of their exact size for the draw and stream 0 reads
 * them; afterwards stream 0 is unset, as Direct3D leaves it. */
static void cpp_device_draw(uint32_t site, uint32_t ret, uint32_t token, int indexed, int up) {
    /* Each refusal names its check in the run's log before the device stop's own report. */
#define CPP_DRAW_STOP() do { fprintf(stderr, "draw refused by the guest check at d3d9_frame_fixture.h:%d\n", __LINE__); \
        cpp_device_stop(site); } while (0)
#ifndef PSYCH_D3D9_NATIVE
    (void)ret;
    (void)token;
    (void)indexed;
    (void)up;
    CPP_DRAW_STOP();
#else
    static PsychD9Draw draw;
    const uint32_t sp = g_esp;
    if (!process_access(sp, indexed ? 28 : up ? 20 : 16, 1))
        CPP_DRAW_STOP();
    if (!cpp_state_ready)
        cpp_state_defaults();
    if (!cpp_in_scene || cpp_bound_declaration < 0 || cpp_decl_count[cpp_bound_declaration] > 16u)
        CPP_DRAW_STOP();
    /* Clear the optional fields read by the host. The state arrays are overwritten below. */
    draw.index_buffer = 0;
    draw.start_vertex = 0;
    draw.vertex_shader = 0;
    draw.pixel_shader = 0;
    memset(draw.stream, 0, sizeof draw.stream);
    draw.primitive = MEM32(sp + 4);
    if (indexed) {
        draw.base_vertex = (int32_t)MEM32(sp + 8);
        draw.start_index = MEM32(sp + 20);
        draw.primitive_count = MEM32(sp + 24);
        const int row = cpp_bound_indices;
        if (row < 0 || !cpp_buffer_host[row] || !cpp_buffer_index[row] || cpp_buffer_locked[row] || cpp_buffer_fvf[row] != 101u)
            CPP_DRAW_STOP();
        const uint32_t count = draw.primitive == 4u ? 3u * draw.primitive_count : draw.primitive_count + 2u;
        if (draw.primitive_count > 0x3fffffffu || (uint64_t)draw.start_index + count > cpp_buffer_size[row] / 2u)
            CPP_DRAW_STOP();
        /* The largest index, in a local over the buffer's bytes: the same value as a running
         * maximum in `draw`, but the compiler can vectorize it (every indexed draw scans its
         * indices; this loop was a twentieth of the title's time, 2026-11-20). */
        {
            const uint8_t *indices = (const uint8_t *)XBOX_PTR(cpp_buffer_storage[row] + 2u * draw.start_index);
            uint16_t largest = 0;
            for (uint32_t i = 0; i < count; i++) {
                uint16_t index;
                memcpy(&index, indices + 2u * i, 2);
                largest = index > largest ? index : largest;
            }
            draw.max_index = largest;
        }
        draw.index_buffer = cpp_buffer_host[row];
    } else if (up) {
        draw.primitive_count = MEM32(sp + 8);
    } else {
        draw.start_vertex = MEM32(sp + 8);
        draw.primitive_count = MEM32(sp + 12);
    }
    uint32_t up_buffer = 0, up_stride = 0;
    if (up) {
        const uint32_t data = MEM32(sp + 12);
        up_stride = MEM32(sp + 16);
        if (draw.primitive < 4u || draw.primitive > 6u || !draw.primitive_count || draw.primitive_count > 0xffffu ||
            !up_stride || up_stride > 256u)
            CPP_DRAW_STOP();
        const uint32_t count = draw.primitive == 4u ? 3u * draw.primitive_count : draw.primitive_count + 2u;
        const uint64_t bytes = (uint64_t)count * up_stride;
        if (bytes > PSYCH_D9_BUFFER_BYTES || !process_access(data, (uint32_t)bytes, 1))
            CPP_DRAW_STOP();
        up_buffer = window_host_request(21, (uint32_t)bytes, 2u, NULL);
        if (!up_buffer || !window_host_buffer_upload(up_buffer, 0, XBOX_PTR(data), (size_t)bytes))
            CPP_DRAW_STOP();
    }
    draw.elements = cpp_decl_count[cpp_bound_declaration];
    memcpy(draw.element, cpp_decl_elements[cpp_bound_declaration], 8u * draw.elements);
    if (cpp_bound_vertex_shader >= 0) {
        draw.vertex_shader = cpp_shader_host[cpp_bound_vertex_shader];
        if (!draw.vertex_shader)
            CPP_DRAW_STOP();
    }
    if (cpp_bound_pixel_shader >= 0) {
        draw.pixel_shader = cpp_shader_host[cpp_bound_pixel_shader];
        if (!draw.pixel_shader)
            CPP_DRAW_STOP();
    }
    /* Only the streams the declaration reads: Direct3D ignores the others, and the game leaves
     * buffers it has released bound to streams it no longer draws from. */
    uint32_t streams_read = 0;
    for (uint32_t e = 0; e < draw.elements; e++) {
        const uint32_t stream = draw.element[e][0] | (uint32_t)draw.element[e][1] << 8;
        if (stream >= CPP_STREAMS)
            CPP_DRAW_STOP();
        streams_read |= 1u << stream;
    }
    for (unsigned i = 0; i < CPP_STREAMS; i++) {
        if (up && i == 0) {
            draw.stream[0].buffer = up_buffer;
            draw.stream[0].offset = 0;
            draw.stream[0].stride = up_stride;
            continue;
        }
        const int row = cpp_stream[i].buffer;
        if (row < 0 || !(streams_read >> i & 1u))
            continue;
        if (!cpp_buffer_host[row] || cpp_buffer_index[row] || cpp_buffer_locked[row])
            CPP_DRAW_STOP();
        draw.stream[i].buffer = cpp_buffer_host[row];
        draw.stream[i].offset = cpp_stream[i].offset;
        draw.stream[i].stride = cpp_stream[i].stride;
    }
    for (unsigned i = 0; i < PSYCH_D9_DRAW_SAMPLERS; i++) {
        const int row = cpp_bound_texture[i];
        if (row >= 0) {
            draw.sampler[i].texture = cpp_di_issued[row].kind == 10u ? cpp_texture_host[row] : cpp_cube_host[row];
            if (!draw.sampler[i].texture)
                CPP_DRAW_STOP();
        } else {
            draw.sampler[i].texture = 0;
        }
        memcpy(draw.sampler[i].state, cpp_sampler_state[i], sizeof draw.sampler[i].state);
    }
    memcpy(draw.render_state, cpp_render_state, sizeof draw.render_state);
    memcpy(draw.viewport, cpp_device_viewport, sizeof draw.viewport);
    memcpy(draw.scissor, cpp_device_scissor, sizeof draw.scissor);
    memcpy(draw.vs_constants, cpp_vertex_constants, sizeof draw.vs_constants);
    memcpy(draw.ps_constants, cpp_pixel_constants, sizeof draw.ps_constants);
    _Static_assert(sizeof draw.stage_state == sizeof cpp_stage_state, "texture stage state layout");
    if (!draw.pixel_shader) /* Only the fixed-function pixel stage reads this array. */
        memcpy(draw.stage_state, cpp_stage_state, sizeof draw.stage_state);
    if (!psych_d9_host_draw(&draw))
        CPP_DRAW_STOP();
    if (up) {
        if (!window_host_request(12, up_buffer, 0, NULL))
            CPP_DRAW_STOP();
        cpp_stream[0].buffer = -1;
        cpp_stream[0].offset = 0;
        cpp_stream[0].stride = 0;
    }
    cpp_di_return(ret, token, indexed ? 7 : up ? 5 : 4, 0);
#undef CPP_DRAW_STOP
#endif
}

/* A colour surface StretchRect accepts: the implicit back buffer (host handle 0) or level 0 of
 * a render-target texture of this device. Returns 0 for anything else. */
static int cpp_stretch_surface(int device, uint32_t object, uint32_t *host, uint32_t *width, uint32_t *height) {
    const int n = cpp_di_owner(object);
    if (n < 0 || !cpp_di_issued[n].references)
        return 0;
    if (cpp_di_issued[n].kind == 21u) {
        const int texture = cpp_level_surface_texture[n];
        if (cpp_texture_usage[texture] != 1u || cpp_level_surface_level[n] || cpp_texture_parent[texture] != device ||
            !cpp_texture_host[texture])
            return 0;
        *host = cpp_texture_host[texture];
        *width = cpp_texture_width[texture];
        *height = cpp_texture_height[texture];
        return 1;
    }
    if (cpp_di_issued[n].kind == 20u && cpp_implicit_object[CPP_IMPLICIT_BACK_BUFFER] &&
        n == cpp_implicit_row[CPP_IMPLICIT_BACK_BUFFER] && cpp_plain_surface_device[n] == device) {
        *host = 0;
        *width = cpp_plain_surface_desc[n][6];
        *height = cpp_plain_surface_desc[n][7];
        return 1;
    }
    return 0;
}

/* StretchRect(pSourceSurface, pSourceRect, pDestSurface, pDestRect, Filter) between colour
 * targets; a NULL rectangle is the whole surface. Stopped (unmeasured HRESULTs): other surface
 * kinds, the same surface twice, rectangles outside their surface or empty, filters other
 * than NONE, POINT and LINEAR. */
static void cpp_device_stretch(int device, uint32_t site, uint32_t ret, uint32_t token) {
#ifndef PSYCH_D3D9_NATIVE
    (void)device;
    (void)ret;
    (void)token;
    cpp_device_stop(site);
#else
    const uint32_t sp = g_esp;
    if (!process_access(sp, 24, 1))
        cpp_device_stop(site);
    uint32_t source, dest, source_width, source_height, dest_width, dest_height;
    if (!cpp_stretch_surface(device, MEM32(sp + 4), &source, &source_width, &source_height) ||
        !cpp_stretch_surface(device, MEM32(sp + 12), &dest, &dest_width, &dest_height))
        cpp_device_stop(site);
    uint32_t rects[2][4] = {{0, 0, source_width, source_height}, {0, 0, dest_width, dest_height}};
    for (unsigned i = 0; i < 2; i++) {
        const uint32_t address = MEM32(sp + 8 + 8 * i);
        if (!address)
            continue;
        if (!process_access(address, 16, 1))
            cpp_device_stop(site);
        memcpy(rects[i], (const void *)XBOX_PTR(address), 16);
    }
    if (!psych_d9_host_stretch(source, rects[0], dest, rects[1], MEM32(sp + 20)))
        cpp_device_stop(site);
    cpp_di_return(ret, token, 6, 0);
#endif
}

/* Present(pSourceRect, pDestRect, hDestWindowOverride, pDirtyRegion): the whole back buffer
 * to the device window, which is the only form the game's swap effect allows. The back
 * buffer keeps its contents afterwards; Direct3D leaves them undefined for this swap effect. */
static void cpp_device_present(uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 20, 1) || MEM32(sp + 4) || MEM32(sp + 8) || MEM32(sp + 12) || MEM32(sp + 16))
        cpp_device_stop(site);
    /* Inside a scene on the back buffer Windows refuses the call; that is not measured. */
    if (cpp_in_scene && cpp_target_color == CPP_TARGET_BACK_BUFFER)
        cpp_device_stop(site);
#ifdef PSYCH_D3D9_NATIVE
    if (!psych_d9_host_present())
        cpp_device_stop(site);
#ifdef __SWITCH__
    /* The player's way out on the console (+ and - held): the run ends here, as a stop with
     * reason 13, and the program tears the window down (runtime/switch/switch_main.c). */
    if (psych_d9_host_quit_requested())
        lock_stop_at(13, token);
#endif
#else
    cpp_device_stop(site);
#endif
    cpp_di_return(ret, token, 5, 0);
}

#ifdef SH2_SOUND_DLLS
static void sound_frame_tick(void); /* sound_dll_fixture.h */
static void sound_counter_tick(void);
#endif
/* Returns 1 when the token was one of these device methods and has been answered. */

/* Diagnosis (finding game state such as the player's position): PSYNX_MEMDUMP="P1,P2,..." with
 * PSYNX_MEMDUMP_DIR writes the guest's readable non-zero pages at those presents (counted from 1)
 * to DIR/memory-P.bin, rows of address + 4096 bytes. Reads only; the run is otherwise unchanged. */
#if defined(SH2_SOUND_DLLS) && !defined(__SWITCH__)
static uint32_t sound_guest_call(uint32_t function,unsigned count,const uint32_t *arguments,int stdcall);
/* PSYNX_LUA_AT="PRESENT:chunk" (desktop diagnosis, not in recorded runs): at that present, the
 * game's own lua_dostring (0x006B0CA0) runs `chunk` on the game's Lua state (the script manager at
 * [0x78BC20]+0x9A34 keeps it at +8), as a level script would; the result goes to the log. Used to
 * reach script paths without walking there (the camp store's date("%m/%d"), 2026-12-05). */
static void cpp_lua_at_present(uint32_t presents) {
    static uint32_t when; static const char *chunk; static int parsed;
    if (!parsed) {
        parsed = 1;
        const char *text = getenv("PSYNX_LUA_AT"), *recording = getenv("PSYCHONAUTS_RECORD_DIR");
        if (text && *text && !(recording && *recording)) {
            char *end; when = (uint32_t)strtoul(text, &end, 10);
            if (*end == ':') chunk = end + 1; else fprintf(stderr, "PSYNX_LUA_AT: expected PRESENT:chunk\n");
        }
    }
    if (!chunk || presents != when) return;
    const uint32_t game = process_access(0x78BC20u, 4, 1) ? MEM32(0x78BC20u) : 0u;
    const uint32_t manager = game + 0x9A34u, state = game && process_access(manager + 8u, 4, 1) ? MEM32(manager + 8u) : 0u;
    const size_t length = strlen(chunk);
    const uint32_t text = state ? galloc((uint32_t)length + 1u) : 0u;
    if (!text) { fprintf(stderr, "lua at present %u: no script state yet\n", presents); return; }
    memcpy((void *)XBOX_PTR(text), chunk, length + 1);
    const uint32_t arguments[2] = {state, text};
    fprintf(stderr, "lua at present %u: %s\n", presents, chunk);
    const uint32_t result = sound_guest_call(0x006B0CA0u, 2, arguments, 0);
    fprintf(stderr, "lua at present %u: lua_dostring returned %d\n", presents, (int)result);
}
#endif
static void cpp_memory_dump_at_present(void) {
    static uint32_t presents, wanted[16], count;static int parsed;
    if (!parsed) {
        parsed = 1;
        const char *list = getenv("PSYNX_MEMDUMP");
        for (const char *p = list; p && *p && count < 16; ) {
            char *end; wanted[count++] = (uint32_t)strtoul(p, &end, 10);
            p = *end == ',' ? end + 1 : end + strlen(end);
        }
    }
    presents++;
#if defined(SH2_SOUND_DLLS) && !defined(__SWITCH__)
    cpp_lua_at_present(presents);
#endif
    /* The route-finding autopilot (d3d9_host.h) steers from the player record (build/project/notes/m7.md). */
    /* PSYNX_AUTOPILOT_RECORD: the player's position (x, y, z floats); 0x100281E8 after loading the
     * Kids' Cabins autosave (build/project/notes/m7.md). */
#ifdef PSYCH_D3D9_NATIVE /* the autopilot lives in the graphics host */
    static uint32_t record; if (!record) { const char *r = getenv("PSYNX_AUTOPILOT_RECORD"); record = r && *r ? (uint32_t)strtoul(r, NULL, 0) : 0x100281E8u; }
    if (psych_d9_host_autopilot_active() && process_access(record, 12, 1)) {
        float p[3]; memcpy(p, (const void *)XBOX_PTR(record), 12);
        psych_d9_host_player_position(p[0], p[1], p[2]);
    }
#endif
    /* PSYNX_WATCH="ADDR:COUNT:EVERY": COUNT floats at guest address ADDR every EVERY presents
     * (the player's position record is 0x788EA8:3, build/project/notes/m7.md). */
    static uint32_t watch_address, watch_count, watch_every; static int watch_parsed;
    if (!watch_parsed) {
        watch_parsed = 1;
        const char *watch = getenv("PSYNX_WATCH");
        if (watch && sscanf(watch, "%i:%u:%u", (int *)&watch_address, &watch_count, &watch_every) != 3) watch_every = 0;
        if (watch_count > 16) watch_count = 16;
    }
    if (watch_every && presents % watch_every == 0 && process_access(watch_address, 4 * watch_count, 1)) {
        fprintf(stderr, "watch %u:", presents);
        for (uint32_t k = 0; k < watch_count; k++) {
            float value; memcpy(&value, (const void *)XBOX_PTR(watch_address + 4 * k), 4);
            fprintf(stderr, " %.1f", value);
        }
        fputc('\n', stderr);
    }
    for (uint32_t i = 0; i < count; i++) {
        if (wanted[i] != presents) continue;
        char path[4096];
        const char *dir = getenv("PSYNX_MEMDUMP_DIR");
        snprintf(path, sizeof path, "%s/memory-%u.bin", dir && *dir ? dir : ".", presents);
        FILE *out = fopen(path, "wb");
        if (!out) { fprintf(stderr, "memory dump: cannot write %s\n", path); return; }
        static const uint8_t zero[4096];
        for (uint64_t va = 0x10000u; va < 0xfc000000u; va += 4096u) {
            if (!process_access((uint32_t)va, 4096, 1) || !memcmp((const void *)XBOX_PTR((uint32_t)va), zero, 4096)) continue;
            const uint32_t address = (uint32_t)va;
            if (fwrite(&address, 4, 1, out) != 1 || fwrite((const void *)XBOX_PTR(address), 4096, 1, out) != 1) break;
        }
        fclose(out);
        fprintf(stderr, "memory dump: present %u to %s\n", presents, path);
    }
}

static int cpp_d3d9_frame_call(uint32_t site, uint32_t ret, uint32_t token) {
    if (token != CPP_D3D9_CLEAR && token != CPP_D3D9_PRESENT && token != CPP_D3D9_DRAW_PRIMITIVE &&
        token != CPP_D3D9_DRAW_INDEXED && token != CPP_D3D9_DRAW_UP && token != CPP_D3D9_STRETCH_RECT)
        return 0;
    pthread_mutex_lock(&cpp_device_lock);
    const uint32_t sp = g_esp;
    if (!process_access(sp - 4, 8, 3))
        cpp_device_stop(site);
    const int n = cpp_di_owner(MEM32(sp));
    if (n < 0 || cpp_di_issued[n].kind != 8u || MEM32(cpp_di_issued[n].vtable + (token & 0xffffu)) != token)
        cpp_device_stop(site);
    if (token == CPP_D3D9_CLEAR)
        cpp_device_clear(site, ret, token);
    else if (token == CPP_D3D9_DRAW_PRIMITIVE || token == CPP_D3D9_DRAW_INDEXED || token == CPP_D3D9_DRAW_UP)
        cpp_device_draw(site, ret, token, token == CPP_D3D9_DRAW_INDEXED, token == CPP_D3D9_DRAW_UP);
    else if (token == CPP_D3D9_STRETCH_RECT)
        cpp_device_stretch(n, site, ret, token);
    else
        cpp_device_present(site, ret, token);
    pthread_mutex_unlock(&cpp_device_lock);
    if (token == CPP_D3D9_PRESENT) cpp_memory_dump_at_present();
#ifdef SH2_SOUND_DLLS
    /* The sound DLLs' timer thread gets a turn at every present (sound_dll_fixture.h), as on
       Windows it runs beside the game, which does not otherwise give up the turn in a level. */
    if (token == CPP_D3D9_PRESENT) sound_frame_tick();
    /* With live mixing (the console) also between frames, every 8 ms of real time (draws, clears). */
    else sound_counter_tick();
#endif
    return 1;
}
