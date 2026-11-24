/* What Direct3D 9's fixed-function texture stages read for D3DTA_TEXTURE when no texture is bound
 * to the stage (runtime/d3d9/d3d9_ffp.c needs it: the game leaves stage 1 on MODULATE with no
 * texture after loading a saved game).
 *
 * A windowed HAL device draws a quad over a 4x4 A8R8G8B8 render target with untransformed-free
 * XYZRHW | DIFFUSE vertices (diffuse 0x80402060) and no texture on any stage, for three stage
 * set-ups, and prints each pixel as ARGB:
 *   select   stage 0 colour and alpha SELECTARG1(TEXTURE): the unbound texture's value itself;
 *   modulate stage 0 MODULATE(TEXTURE, DIFFUSE) for colour and alpha;
 *   stage1   stage 0 SELECTARG1(DIFFUSE), stage 1 MODULATE(TEXTURE, CURRENT) (the game's case);
 *   after    stage 0 MODULATE(TEXTURE, DIFFUSE), stage 1 SELECTARG1(TFACTOR 0xff00ff00): does an
 *            unbound stage also end the stages after it?
 *   control  stage 0 SELECTARG1(DIFFUSE), stage 1 SELECTARG1(TFACTOR): no texture read.
 * Output: one JSON object on stdout. Build and run: tools/windows/capture_d3d9_ffp_unbound.py. */
#include <d3d9.h>
#include <stdio.h>

struct vertex { float x, y, z, rhw; DWORD color; };

static LRESULT CALLBACK procedure(HWND w, UINT m, WPARAM a, LPARAM b) { return DefWindowProcA(w, m, a, b); }

static DWORD draw(IDirect3DDevice9 *device, IDirect3DSurface9 *target, IDirect3DSurface9 *copy, int setup) {
    static const struct vertex quad[4] = {
        {-0.5f, -0.5f, 0.5f, 1.0f, 0x80402060u}, {3.5f, -0.5f, 0.5f, 1.0f, 0x80402060u},
        {-0.5f, 3.5f, 0.5f, 1.0f, 0x80402060u}, {3.5f, 3.5f, 0.5f, 1.0f, 0x80402060u}};
    IDirect3DDevice9_SetRenderTarget(device, 0, target);
    IDirect3DDevice9_Clear(device, 0, NULL, D3DCLEAR_TARGET, 0x11223344u, 1.0f, 0);
    for (DWORD s = 0; s < 8; s++) {
        IDirect3DDevice9_SetTexture(device, s, NULL);
        IDirect3DDevice9_SetTextureStageState(device, s, D3DTSS_COLOROP, D3DTOP_DISABLE);
        IDirect3DDevice9_SetTextureStageState(device, s, D3DTSS_ALPHAOP, D3DTOP_DISABLE);
    }
    if (setup == 0) {
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
    } else if (setup == 1) {
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLOROP, D3DTOP_MODULATE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
    } else if (setup == 3 || setup == 4) {
        IDirect3DDevice9_SetRenderState(device, D3DRS_TEXTUREFACTOR, 0xff00ff00u);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLOROP, setup == 3 ? D3DTOP_MODULATE : D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLORARG1, setup == 3 ? D3DTA_TEXTURE : D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAOP, setup == 3 ? D3DTOP_MODULATE : D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAARG1, setup == 3 ? D3DTA_TEXTURE : D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_COLORARG1, D3DTA_TFACTOR);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_ALPHAARG1, D3DTA_TFACTOR);
    } else {
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLOROP, D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_COLORARG1, D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1);
        IDirect3DDevice9_SetTextureStageState(device, 0, D3DTSS_ALPHAARG1, D3DTA_DIFFUSE);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_COLOROP, D3DTOP_MODULATE);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_COLORARG2, D3DTA_CURRENT);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
        IDirect3DDevice9_SetTextureStageState(device, 1, D3DTSS_ALPHAARG2, D3DTA_CURRENT);
    }
    IDirect3DDevice9_BeginScene(device);
    IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLESTRIP, 2, quad, sizeof *quad);
    IDirect3DDevice9_EndScene(device);
    D3DLOCKED_RECT locked;
    if (FAILED(IDirect3DDevice9_GetRenderTargetData(device, target, copy)) ||
        FAILED(IDirect3DSurface9_LockRect(copy, &locked, NULL, D3DLOCK_READONLY)))
        return 0xdeadbeefu;
    const DWORD pixel = ((const DWORD *)locked.pBits)[1 * (locked.Pitch / 4) + 1];
    IDirect3DSurface9_UnlockRect(copy);
    return pixel;
}

int main(void) {
    WNDCLASSA c = {0};
    c.lpfnWndProc = procedure;
    c.hInstance = GetModuleHandleA(NULL);
    c.lpszClassName = "ffp_unbound";
    RegisterClassA(&c);
    HWND window = CreateWindowA("ffp_unbound", "ffp", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, c.hInstance, NULL);
    IDirect3D9 *d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!window || !d3d) return 2;
    D3DPRESENT_PARAMETERS p = {0};
    p.Windowed = TRUE;
    p.SwapEffect = D3DSWAPEFFECT_DISCARD;
    p.BackBufferFormat = D3DFMT_UNKNOWN;
    p.hDeviceWindow = window;
    IDirect3DDevice9 *device = NULL;
    if (FAILED(IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, window,
                                       D3DCREATE_SOFTWARE_VERTEXPROCESSING, &p, &device)))
        return 3;
    IDirect3DSurface9 *target = NULL, *copy = NULL;
    if (FAILED(IDirect3DDevice9_CreateRenderTarget(device, 4, 4, D3DFMT_A8R8G8B8, D3DMULTISAMPLE_NONE, 0, FALSE, &target, NULL)) ||
        FAILED(IDirect3DDevice9_CreateOffscreenPlainSurface(device, 4, 4, D3DFMT_A8R8G8B8, D3DPOOL_SYSTEMMEM, &copy, NULL)))
        return 4;
    IDirect3DDevice9_SetFVF(device, D3DFVF_XYZRHW | D3DFVF_DIFFUSE);
    IDirect3DDevice9_SetRenderState(device, D3DRS_LIGHTING, FALSE);
    IDirect3DDevice9_SetRenderState(device, D3DRS_ZENABLE, D3DZB_FALSE);
    IDirect3DDevice9_SetRenderState(device, D3DRS_CULLMODE, D3DCULL_NONE);
    D3DADAPTER_IDENTIFIER9 id;
    IDirect3D9_GetAdapterIdentifier(d3d, D3DADAPTER_DEFAULT, 0, &id);
    printf("{\"adapter\":\"%s\",\"diffuse\":\"80402060\",\"tfactor\":\"ff00ff00\",\"select\":\"%08lx\",\"modulate\":\"%08lx\","
           "\"stage1\":\"%08lx\",\"after\":\"%08lx\",\"control\":\"%08lx\"}\n",
           id.Description, (unsigned long)draw(device, target, copy, 0), (unsigned long)draw(device, target, copy, 1),
           (unsigned long)draw(device, target, copy, 2), (unsigned long)draw(device, target, copy, 3),
           (unsigned long)draw(device, target, copy, 4));
    IDirect3DSurface9_Release(copy);
    IDirect3DSurface9_Release(target);
    IDirect3DDevice9_Release(device);
    IDirect3D9_Release(d3d);
    DestroyWindow(window);
    return 0;
}
