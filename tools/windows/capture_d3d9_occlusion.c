/* Synthetic Win32 D3D9 occlusion timeline, with no game files or input. */
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>
#include <stdio.h>

static void status(const char *label, HRESULT hr)
{
    printf("%s %08lx\n", label, (unsigned long)(DWORD)hr);
}

static void sample(IDirect3DQuery9 *query, const char *label, DWORD flags)
{
    DWORD count = 0xabcdef12;
    HRESULT hr = IDirect3DQuery9_GetData(query, &count, sizeof(count), flags);
    printf("%s %08lx %08lx\n", label, (unsigned long)(DWORD)hr, (unsigned long)count);
}

static int wait_result(IDirect3DQuery9 *query, const char *label)
{
    for (unsigned i = 0; i < 500; i++) {
        DWORD count = 0xabcdef12;
        HRESULT hr = IDirect3DQuery9_GetData(query, &count, sizeof(count), D3DGETDATA_FLUSH);
        if (hr != S_FALSE) {
            printf("%s %08lx %08lx\n", label, (unsigned long)(DWORD)hr, (unsigned long)count);
            return hr == S_OK;
        }
        Sleep(1);
    }
    return 0;
}

int main(void)
{
    HWND window = CreateWindowA("STATIC", "D3D9 occlusion probe", WS_POPUP, 0, 0,
                                64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    IDirect3D9 *d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!window || !d3d) return 1;
    D3DPRESENT_PARAMETERS pp = {0};
    pp.Windowed = TRUE;
    pp.BackBufferWidth = 64;
    pp.BackBufferHeight = 64;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.hDeviceWindow = window;
    IDirect3DDevice9 *device = NULL;
    if (FAILED(IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, window,
                                      D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &device))) return 2;
    IDirect3DQuery9 *query = NULL;
    if (FAILED(IDirect3DDevice9_CreateQuery(device, D3DQUERYTYPE_OCCLUSION, &query))) return 3;
    sample(query, "fresh_getdata", 0);
    status("end_without_begin", IDirect3DQuery9_Issue(query, D3DISSUE_END));
    if (!wait_result(query, "idle_end_result")) return 4;

    if (FAILED(IDirect3DDevice9_SetFVF(device, D3DFVF_XYZRHW | D3DFVF_DIFFUSE)) ||
        FAILED(IDirect3DDevice9_SetRenderState(device, D3DRS_CULLMODE, D3DCULL_NONE)) ||
        FAILED(IDirect3DDevice9_BeginScene(device))) return 5;
    const struct { float x, y, z, w; DWORD color; } quad[] = {
        {7.5f, 7.5f, 0, 1, 0xffffffff}, {15.5f, 7.5f, 0, 1, 0xffffffff},
        {7.5f, 15.5f, 0, 1, 0xffffffff}, {15.5f, 15.5f, 0, 1, 0xffffffff},
    };
    status("issue_begin", IDirect3DQuery9_Issue(query, D3DISSUE_BEGIN));
    sample(query, "active_getdata", 0);
    status("issue_begin_again", IDirect3DQuery9_Issue(query, D3DISSUE_BEGIN));
    if (FAILED(IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLESTRIP, 2,
                                                quad, sizeof(quad[0])))) return 6;
    status("issue_end", IDirect3DQuery9_Issue(query, D3DISSUE_END));
    if (FAILED(IDirect3DDevice9_EndScene(device))) return 7;
    if (!wait_result(query, "draw_result")) return 8;
    sample(query, "draw_result_again", 0);
    status("null_poll", IDirect3DQuery9_GetData(query, NULL, 0, 0));
    status("end_again", IDirect3DQuery9_Issue(query, D3DISSUE_END));
    if (!wait_result(query, "repeated_end_result")) return 9;

    IDirect3DQuery9_Release(query);
    IDirect3DDevice9_Release(device);
    IDirect3D9_Release(d3d);
    DestroyWindow(window);
    return 0;
}
