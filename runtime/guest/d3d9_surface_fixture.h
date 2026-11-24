/* Stand-alone Direct3D surfaces (object kind 20): surfaces the device creates directly,
 * which are not a level of a texture: depth-stencil surfaces, and the device's own two.
 *
 * The back buffer and the automatic depth-stencil surface are implicit: the device owns
 * them, so they are not destroyed when the game's last reference goes; the same object is
 * handed out again. While the game holds one, it holds one reference on the device. (The exact counts Windows reports for
 * implicit surfaces have not been measured.)
 *
 * Surfaces that belong to a cube texture are kind 12 (d3d9_cube_fixture.h); they share
 * their container's lifetime and count references differently.
 *
 * Included only in whole-game builds. Shares the device lock and the issued-object table.
 */
#define CPP_D3D9_CREATE_DEPTH_STENCIL_SURFACE 0xfd180074u /* IDirect3DDevice9 slot 29 */
#define CPP_D3D9_PLAIN_SURFACE_FAMILY 0xfd240000u         /* kind 20 vtable tokens */

static uint32_t cpp_plain_surface_host[CPP_DI_LIMIT];   /* graphics host resource handle */
static int cpp_plain_surface_device[CPP_DI_LIMIT];      /* row of the device that created it */
static uint32_t cpp_plain_surface_desc[CPP_DI_LIMIT][8]; /* D3DSURFACE_DESC */
static uint8_t cpp_plain_surface_implicit[CPP_DI_LIMIT]; /* owned by the device, no host resource */

/* A device child is gone: drop its reference on the device, and release the host device
 * when that was the last one. */
static void cpp_device_child_released(int device, uint32_t site) {
    if (device < 0 || cpp_di_issued[device].kind != 8u || cpp_di_owner(cpp_di_issued[device].object) != device)
        cpp_device_stop(site);
    if (cpp_di_issued[device].references == 1u) {
        if (cpp_device_parent < 0 || !window_host_request(7, 0, 0, NULL))
            cpp_device_stop(site);
        --cpp_di_issued[cpp_device_parent].references;
        cpp_device_parent = -1;
    }
    --cpp_di_issued[device].references;
}

/* IDirect3DDevice9::CreateDepthStencilSurface(Width, Height, Format, MultiSample,
 * MultisampleQuality, Discard, ppSurface, pSharedHandle). */
static void cpp_create_depth_stencil_surface(int device, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 36, 1))
        cpp_device_stop(site);
    const uint32_t width = MEM32(sp + 4), height = MEM32(sp + 8), format = MEM32(sp + 12);
    const uint32_t multisample = MEM32(sp + 16), quality = MEM32(sp + 20), discard = MEM32(sp + 24);
    const uint32_t out = MEM32(sp + 28), shared = MEM32(sp + 32);
    /* D24S8, D24X8 or D16, not multisampled, up to 4096 on a side. Anything else is not
     * answered yet: the HRESULT Windows gives for it has not been measured. */
    if (!process_access(out, 4, 3) || shared || multisample || quality || discard > 1u ||
        (format != 75u && format != 77u && format != 80u) || !width || !height || width > 4096u || height > 4096u ||
        cpp_di_count >= CPP_DI_LIMIT || cpp_di_issued[device].references == UINT32_MAX)
        cpp_device_stop(site);
    const uint32_t handle = window_host_request(32, width, height | (format << 16), NULL);
    if (!handle)
        cpp_device_stop(site);
    const unsigned row = cpp_di_count;
    const uint32_t object = cpp_di_issue(20);
    const uint32_t desc[8] = {format, 1u /* D3DRTYPE_SURFACE */, 2u /* D3DUSAGE_DEPTHSTENCIL */, 0u /* D3DPOOL_DEFAULT */,
                              0u, 0u, width, height};
    memcpy(cpp_plain_surface_desc[row], desc, sizeof desc);
    cpp_plain_surface_host[row] = handle;
    cpp_plain_surface_device[row] = device;
    ++cpp_di_issued[device].references;
    MEM32(out) = object;
    cpp_di_return(ret, token, 9, 0);
}

/* The device's two implicit surfaces, as CreateDevice accepts them (d3d9_device_fixture.h):
 * the 640x480 A8R8G8B8 back buffer and the automatic D24S8 depth-stencil surface. */
enum { CPP_IMPLICIT_BACK_BUFFER = 0, CPP_IMPLICIT_DEPTH_STENCIL = 1 };
static uint32_t cpp_implicit_object[2]; /* 0 until the game first asks for it */
static int cpp_implicit_row[2];

/* One more reference on an implicit surface for the game; creates the object the first time. */
static uint32_t cpp_implicit_surface_reference(int device, unsigned which, uint32_t site) {
    if (!cpp_implicit_object[which]) {
        if (cpp_di_count >= CPP_DI_LIMIT || cpp_di_issued[device].references == UINT32_MAX)
            cpp_device_stop(site);
        const unsigned row = cpp_di_count;
        const uint32_t color[8] = {21u, 1u /* D3DRTYPE_SURFACE */, 1u /* D3DUSAGE_RENDERTARGET */, 0u, 0u, 0u, 640u, 480u};
        const uint32_t depth[8] = {75u, 1u, 2u /* D3DUSAGE_DEPTHSTENCIL */, 0u, 0u, 0u, 640u, 480u};
        cpp_implicit_object[which] = cpp_di_issue(20);
        cpp_implicit_row[which] = (int)row;
        memcpy(cpp_plain_surface_desc[row], which == CPP_IMPLICIT_BACK_BUFFER ? color : depth, sizeof color);
        cpp_plain_surface_host[row] = 0;
        cpp_plain_surface_device[row] = device;
        cpp_plain_surface_implicit[row] = 1;
        ++cpp_di_issued[device].references;
        return cpp_implicit_object[which];
    }
    const int row = cpp_implicit_row[which];
    if (cpp_plain_surface_device[row] != device || cpp_di_issued[row].references == UINT32_MAX)
        cpp_device_stop(site);
    if (!cpp_di_issued[row].references) {
        if (cpp_di_issued[device].references == UINT32_MAX)
            cpp_device_stop(site);
        ++cpp_di_issued[device].references;
    }
    ++cpp_di_issued[row].references;
    return cpp_implicit_object[which];
}

/* Methods of a stand-alone surface. */
static void cpp_plain_surface_method(int n, unsigned slot, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (slot <= 2u) {
        if (slot == 2u && cpp_di_issued[n].references == 1u) {
            if (!cpp_plain_surface_implicit[n]) {
                if (!window_host_request(12, cpp_plain_surface_host[n], 0, NULL))
                    cpp_device_stop(site);
                cpp_plain_surface_host[n] = 0;
            }
            cpp_device_child_released(cpp_plain_surface_device[n], site);
        }
        cpp_di_iunknown(site, ret, token);
        return;
    }
    if (slot == 12u) { /* GetDesc(D3DSURFACE_DESC *) */
        if (!process_access(sp, 8, 1) || !process_access(MEM32(sp + 4), 32, 3))
            cpp_device_stop(site);
        memcpy(XBOX_PTR(MEM32(sp + 4)), cpp_plain_surface_desc[n], 32);
        cpp_di_return(ret, token, 2, 0);
        return;
    }
    cpp_device_stop(site);
}

/* ---- Surfaces that are a level of a texture (object kind 21) -------------------------
 *
 * Measured on Windows (manifests/windows/d3d9_texture_windows_reference.json):
 * GetSurfaceLevel returns the same object every time; the surface has no count of its own,
 * AddRef and Release go to the texture and return the texture's count; a level outside the
 * texture gives D3DERR_INVALIDCALL and a NULL pointer. The surface is valid as long as the
 * texture is. */
#define CPP_D3D9_GET_SURFACE_LEVEL 0xfd1a0048u    /* IDirect3DTexture9 slot 18 */
#define CPP_D3D9_LEVEL_SURFACE_FAMILY 0xfd250000u /* kind 21 vtable tokens */

static uint32_t cpp_level_surface_object[CPP_DI_LIMIT][12]; /* by texture row and level; 0 until asked for */
static int cpp_level_surface_texture[CPP_DI_LIMIT];         /* by surface row */
static uint32_t cpp_level_surface_level[CPP_DI_LIMIT];

static void cpp_level_surfaces_drop(int texture) {
    for (unsigned i = 0; i < cpp_di_count; i++) {
        if (cpp_di_issued[i].kind == 21u && cpp_level_surface_texture[i] == texture)
            cpp_di_issued[i].references = 0;
    }
    memset(cpp_level_surface_object[texture], 0, sizeof cpp_level_surface_object[texture]);
}

/* The last reference on a texture went through one of its surfaces. */
static void cpp_texture_released_by_surface(int texture, uint32_t site) {
    if (!window_host_request(12, cpp_texture_host[texture], 0, NULL))
        cpp_device_stop(site);
    cpp_texture_host[texture] = 0;
    cpp_device_child_released(cpp_texture_parent[texture], site);
    cpp_level_surfaces_drop(texture);
}

/* IDirect3DTexture9::GetSurfaceLevel(Level, ppSurfaceLevel). */
static void cpp_get_surface_level(int texture, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 12, 1))
        cpp_device_stop(site);
    const uint32_t level = MEM32(sp + 4), out = MEM32(sp + 8);
    if (!process_access(out, 4, 3))
        cpp_device_stop(site);
    if (level >= cpp_texture_levels[texture]) {
        MEM32(out) = 0;
        cpp_di_return(ret, token, 3, 0x8876086cu);
        return;
    }
    if (level >= 12u || cpp_di_issued[texture].references == UINT32_MAX)
        cpp_device_stop(site);
    if (!cpp_level_surface_object[texture][level]) {
        if (cpp_di_count >= CPP_DI_LIMIT)
            cpp_device_stop(site);
        const unsigned row = cpp_di_count;
        cpp_level_surface_object[texture][level] = cpp_di_issue(21);
        cpp_level_surface_texture[row] = texture;
        cpp_level_surface_level[row] = level;
    }
    ++cpp_di_issued[texture].references;
    MEM32(out) = cpp_level_surface_object[texture][level];
    cpp_di_return(ret, token, 3, 0);
}

static void cpp_level_surface_method(int n, unsigned slot, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    const int texture = cpp_level_surface_texture[n];
    const uint32_t level = cpp_level_surface_level[n];
    if (cpp_di_issued[texture].kind != 10u || cpp_di_owner(cpp_di_issued[texture].object) != texture)
        cpp_device_stop(site);
    if (slot == 0u) { /* QueryInterface(riid, ppvObject): IUnknown and IDirect3DSurface9 only */
        if (!process_access(sp, 12, 1) || !process_access(MEM32(sp + 4), 16, 1) || !process_access(MEM32(sp + 8), 4, 3))
            cpp_device_stop(site);
        const void *iid = XBOX_PTR(MEM32(sp + 4));
        if ((memcmp(iid, cpp_di_unknown_iid, 16) && memcmp(iid, cpp_d3d9_surface_iid, 16)) ||
            cpp_di_issued[texture].references == UINT32_MAX)
            cpp_device_stop(site);
        ++cpp_di_issued[texture].references;
        MEM32(MEM32(sp + 8)) = cpp_di_issued[n].object;
        cpp_di_return(ret, token, 3, 0);
    } else if (slot == 1u) { /* AddRef */
        if (cpp_di_issued[texture].references == UINT32_MAX)
            cpp_device_stop(site);
        cpp_di_return(ret, token, 1, ++cpp_di_issued[texture].references);
    } else if (slot == 2u) { /* Release */
        const uint32_t left = --cpp_di_issued[texture].references;
        if (!left)
            cpp_texture_released_by_surface(texture, site);
        cpp_di_return(ret, token, 1, left);
    } else if (slot == 11u) { /* GetContainer(riid, ppContainer): the texture, with a reference */
        if (!process_access(sp, 12, 1) || !process_access(MEM32(sp + 4), 16, 1) || !process_access(MEM32(sp + 8), 4, 3))
            cpp_device_stop(site);
        if (memcmp(XBOX_PTR(MEM32(sp + 4)), cpp_d3d9_texture_iid, 16) || cpp_di_issued[texture].references == UINT32_MAX)
            cpp_device_stop(site);
        ++cpp_di_issued[texture].references;
        MEM32(MEM32(sp + 8)) = cpp_di_issued[texture].object;
        cpp_di_return(ret, token, 3, 0);
    } else if (slot == 12u) { /* GetDesc(D3DSURFACE_DESC *): as the texture's GetLevelDesc */
        if (!process_access(sp, 8, 1) || !process_access(MEM32(sp + 4), 32, 3))
            cpp_device_stop(site);
        uint32_t width = cpp_texture_width[texture] >> level, height = cpp_texture_height[texture] >> level;
        if (!width) width = 1;
        if (!height) height = 1;
        const uint32_t managed = cpp_texture_managed[texture];
        const uint32_t desc[8] = {managed ? managed : 21u, 1u, cpp_texture_usage[texture], cpp_texture_pool[texture], 0u, 0u, width, height};
        memcpy(XBOX_PTR(MEM32(sp + 4)), desc, sizeof desc);
        cpp_di_return(ret, token, 2, 0);
    } else {
        cpp_device_stop(site);
    }
}

/* Returns 1 when the token was a texture-level surface call and has been answered. */
static int cpp_d3d9_level_surface_call(uint32_t site, uint32_t ret, uint32_t token) {
    const int get = token == CPP_D3D9_GET_SURFACE_LEVEL;
    if (!get && (token & 0xffff0000u) != CPP_D3D9_LEVEL_SURFACE_FAMILY)
        return 0;
    pthread_mutex_lock(&cpp_device_lock);
    const uint32_t sp = g_esp;
    const unsigned slot = (token & 0xffffu) / 4u;
    if ((token & 3u) || (!get && slot >= 17u) || !process_access(sp - 4, 8, 3))
        cpp_device_stop(site);
    const int n = cpp_di_owner(MEM32(sp));
    if (n < 0 || cpp_di_issued[n].kind != (get ? 10u : 21u) || MEM32(cpp_di_issued[n].vtable + 4u * slot) != token)
        cpp_device_stop(site);
    if (get)
        cpp_get_surface_level(n, site, ret, token);
    else
        cpp_level_surface_method(n, slot, site, ret, token);
    pthread_mutex_unlock(&cpp_device_lock);
    return 1;
}

/* Returns 1 when the token was a stand-alone surface call and has been answered. */
static int cpp_d3d9_surface_call(uint32_t site, uint32_t ret, uint32_t token) {
    const int create = token == CPP_D3D9_CREATE_DEPTH_STENCIL_SURFACE;
    const int device_method = create;
    if (!device_method && (token & 0xffff0000u) != CPP_D3D9_PLAIN_SURFACE_FAMILY)
        return 0;
    pthread_mutex_lock(&cpp_device_lock);
    const uint32_t sp = g_esp;
    const unsigned slot = (token & 0xffffu) / 4u;
    if ((token & 3u) || (!device_method && slot >= 17u) || !process_access(sp - 4, 8, 3))
        cpp_device_stop(site);
    const int n = cpp_di_owner(MEM32(sp));
    if (n < 0 || cpp_di_issued[n].kind != (device_method ? 8u : 20u) || MEM32(cpp_di_issued[n].vtable + 4u * slot) != token)
        cpp_device_stop(site);
    if (create)
        cpp_create_depth_stencil_surface(n, site, ret, token);
    else
        cpp_plain_surface_method(n, slot, site, ret, token);
    pthread_mutex_unlock(&cpp_device_lock);
    return 1;
}

/* ---- The device's render target and depth-stencil surface ------------------------------
 *
 * IDirect3DDevice9 slots 37 to 40. One render target (index 0). The graphics host is told
 * on every change (request 33) so that later clears and draws go to the right place. */
#define CPP_D3D9_SET_RENDER_TARGET 0xfd180094u
#define CPP_D3D9_GET_RENDER_TARGET 0xfd180098u
#define CPP_D3D9_SET_DEPTH_STENCIL_SURFACE 0xfd18009cu
#define CPP_D3D9_GET_DEPTH_STENCIL_SURFACE 0xfd1800a0u
#define CPP_D3D9_GET_BACK_BUFFER 0xfd180048u           /* IDirect3DDevice9 slot 18 */
#define CPP_TARGET_BACK_BUFFER (-1)
#define CPP_TARGET_NO_DEPTH (-1)
#define CPP_TARGET_DEVICE_DEPTH (-2)

static int cpp_target_color = CPP_TARGET_BACK_BUFFER;  /* row of the render-target surface */
static int cpp_target_depth = CPP_TARGET_DEVICE_DEPTH; /* row of the depth-stencil surface */
/* D3DVIEWPORT9: X, Y, Width, Height, MinZ, MaxZ (the last two are float bits).
 * Setting a render target resets it to the whole target. */
static uint32_t cpp_device_viewport[6] = {0u, 0u, 640u, 480u, 0u, 0x3f800000u};
/* The scissor rectangle (RECT: left, top, right, bottom); reset the same way. */
static uint32_t cpp_device_scissor[4] = {0u, 0u, 640u, 480u};

/* Graphics host handles for the current targets. */
static int cpp_targets_apply(void) {
    uint32_t color = 0, depth = 0;
    if (cpp_target_color != CPP_TARGET_BACK_BUFFER)
        color = cpp_texture_host[cpp_level_surface_texture[cpp_target_color]];
    if (cpp_target_depth == CPP_TARGET_DEVICE_DEPTH)
        depth = 0xffffffffu;
    else if (cpp_target_depth != CPP_TARGET_NO_DEPTH)
        depth = cpp_plain_surface_host[cpp_target_depth];
    return window_host_request(33, color, depth, NULL) == 1u;
}

static void cpp_set_render_target(int device, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 12, 1))
        cpp_device_stop(site);
    /* Index 0 only, and a surface: the HRESULTs for other indices and for NULL are not measured. */
    const int n = MEM32(sp + 4) ? -1 : cpp_di_owner(MEM32(sp + 8));
    if (n < 0)
        cpp_device_stop(site);
    int target;
    uint32_t width, height;
    if (cpp_di_issued[n].kind == 21u) {
        /* Level 0 of a render-target texture (those have one level). */
        const int texture = cpp_level_surface_texture[n];
        if (cpp_texture_usage[texture] != 1u || cpp_level_surface_level[n] || cpp_texture_parent[texture] != device)
            cpp_device_stop(site);
        target = n;
        width = cpp_texture_width[texture];
        height = cpp_texture_height[texture];
    } else if (cpp_di_issued[n].kind == 20u && cpp_implicit_object[CPP_IMPLICIT_BACK_BUFFER] &&
               n == cpp_implicit_row[CPP_IMPLICIT_BACK_BUFFER] && cpp_plain_surface_device[n] == device) {
        target = CPP_TARGET_BACK_BUFFER;
        width = cpp_plain_surface_desc[n][6];
        height = cpp_plain_surface_desc[n][7];
    } else {
        cpp_device_stop(site);
    }
    const int previous = cpp_target_color;
    cpp_target_color = target;
    if (!cpp_targets_apply()) {
        cpp_target_color = previous;
        cpp_device_stop(site);
    }
    cpp_device_viewport[0] = 0;
    cpp_device_viewport[1] = 0;
    cpp_device_viewport[2] = width;
    cpp_device_viewport[3] = height;
    cpp_device_viewport[4] = 0;
    cpp_device_viewport[5] = 0x3f800000u;
    cpp_device_scissor[0] = 0;
    cpp_device_scissor[1] = 0;
    cpp_device_scissor[2] = width;
    cpp_device_scissor[3] = height;
    cpp_di_return(ret, token, 3, 0);
}

static void cpp_set_depth_stencil_surface(int device, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 8, 1))
        cpp_device_stop(site);
    int target = CPP_TARGET_NO_DEPTH; /* NULL: no depth-stencil surface */
    if (MEM32(sp + 4)) {
        const int n = cpp_di_owner(MEM32(sp + 4));
        if (n < 0 || cpp_di_issued[n].kind != 20u || cpp_plain_surface_desc[n][2] != 2u || cpp_plain_surface_device[n] != device)
            cpp_device_stop(site);
        target = cpp_plain_surface_implicit[n] ? CPP_TARGET_DEVICE_DEPTH : n;
    }
    const int previous = cpp_target_depth;
    cpp_target_depth = target;
    if (!cpp_targets_apply()) {
        cpp_target_depth = previous;
        cpp_device_stop(site);
    }
    cpp_di_return(ret, token, 2, 0);
}

/* GetRenderTarget(RenderTargetIndex, ppRenderTarget) and GetDepthStencilSurface(ppZStencilSurface):
 * the current surface, with one more reference for the game. */
static void cpp_get_device_target(int device, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    const int color = token == CPP_D3D9_GET_RENDER_TARGET;
    if (!process_access(sp, color ? 12 : 8, 1))
        cpp_device_stop(site);
    const uint32_t out = MEM32(sp + (color ? 8 : 4));
    const int row = color ? cpp_target_color : cpp_target_depth;
    /* Not measured, so not answered: another index, a NULL pointer, no depth-stencil surface. */
    if ((color && MEM32(sp + 4)) || !process_access(out, 4, 3) || (!color && row == CPP_TARGET_NO_DEPTH))
        cpp_device_stop(site);
    uint32_t object;
    if (color && row == CPP_TARGET_BACK_BUFFER) {
        object = cpp_implicit_surface_reference(device, CPP_IMPLICIT_BACK_BUFFER, site);
    } else if (!color && row == CPP_TARGET_DEVICE_DEPTH) {
        object = cpp_implicit_surface_reference(device, CPP_IMPLICIT_DEPTH_STENCIL, site);
    } else {
        /* A texture level counts on its texture; a stand-alone surface on itself. */
        const int counted = cpp_di_issued[row].kind == 21u ? cpp_level_surface_texture[row] : row;
        if (!cpp_di_issued[row].references || !cpp_di_issued[counted].references ||
            cpp_di_issued[counted].references == UINT32_MAX)
            cpp_device_stop(site);
        ++cpp_di_issued[counted].references;
        object = cpp_di_issued[row].object;
    }
    MEM32(out) = object;
    cpp_di_return(ret, token, color ? 3 : 2, 0);
}

/* GetBackBuffer(iSwapChain, iBackBuffer, Type, ppBackBuffer): the device's one back buffer, with
 * one more reference, whatever the current render target is. Only swap chain 0, back buffer 0
 * and D3DBACKBUFFER_TYPE_MONO exist; anything else, or a NULL pointer, has an unmeasured
 * HRESULT and stops. */
static void cpp_get_back_buffer(int device, uint32_t site, uint32_t ret, uint32_t token) {
    const uint32_t sp = g_esp;
    if (!process_access(sp, 20, 1))
        cpp_device_stop(site);
    const uint32_t out = MEM32(sp + 16);
    if (MEM32(sp + 4) || MEM32(sp + 8) || MEM32(sp + 12) || !process_access(out, 4, 3))
        cpp_device_stop(site);
    MEM32(out) = cpp_implicit_surface_reference(device, CPP_IMPLICIT_BACK_BUFFER, site);
    cpp_di_return(ret, token, 5, 0);
}

/* Returns 1 when the token was one of the five target methods and has been answered. */
static int cpp_d3d9_target_call(uint32_t site, uint32_t ret, uint32_t token) {
    if (token != CPP_D3D9_SET_RENDER_TARGET && token != CPP_D3D9_GET_RENDER_TARGET &&
        token != CPP_D3D9_SET_DEPTH_STENCIL_SURFACE && token != CPP_D3D9_GET_DEPTH_STENCIL_SURFACE &&
        token != CPP_D3D9_GET_BACK_BUFFER)
        return 0;
    pthread_mutex_lock(&cpp_device_lock);
    const uint32_t sp = g_esp;
    if (!process_access(sp - 4, 8, 3))
        cpp_device_stop(site);
    const int n = cpp_di_owner(MEM32(sp));
    if (n < 0 || cpp_di_issued[n].kind != 8u || MEM32(cpp_di_issued[n].vtable + (token & 0xffffu)) != token)
        cpp_device_stop(site);
    if (token == CPP_D3D9_SET_RENDER_TARGET)
        cpp_set_render_target(n, site, ret, token);
    else if (token == CPP_D3D9_SET_DEPTH_STENCIL_SURFACE)
        cpp_set_depth_stencil_surface(n, site, ret, token);
    else if (token == CPP_D3D9_GET_BACK_BUFFER)
        cpp_get_back_buffer(n, site, ret, token);
    else
        cpp_get_device_target(n, site, ret, token);
    pthread_mutex_unlock(&cpp_device_lock);
    return 1;
}
