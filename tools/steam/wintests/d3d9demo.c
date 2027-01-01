/* w31-q: a small Direct3D 9 test program for Proton/Wine on Hydra (Steam stage S4).
 * GPL-3.0-only, part of Hydra. A window with a rotating triangle (fixed-function pipeline, no
 * shaders), run for N seconds; the first frame is read back and checked (the triangle's
 * colour in the middle, the clear colour in a corner). Prints one result line:
 *   D3D9DEMO: <bits>-bit adapter "<name>" frames F in S s = X fps, readback OK|FAIL
 * Usage: d3d9demo.exe [seconds]   (exit code 0 only if the readback matched)
 */
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define W 640
#define H 480

struct vtx {
    float x, y, z, rhw;
    DWORD c;
};

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_CLOSE) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

static int check(IDirect3DDevice9 *dev) {
    IDirect3DSurface9 *rt = NULL, *sys = NULL;
    D3DLOCKED_RECT lr;
    int ok = 0;
    if (FAILED(IDirect3DDevice9_GetRenderTarget(dev, 0, &rt)))
        return 0;
    if (SUCCEEDED(IDirect3DDevice9_CreateOffscreenPlainSurface(dev, W, H, D3DFMT_X8R8G8B8, D3DPOOL_SYSTEMMEM, &sys, NULL)) &&
        SUCCEEDED(IDirect3DDevice9_GetRenderTargetData(dev, rt, sys)) && SUCCEEDED(IDirect3DSurface9_LockRect(sys, &lr, NULL, D3DLOCK_READONLY))) {
        DWORD mid = ((DWORD *)((BYTE *)lr.pBits + (H / 2) * lr.Pitch))[W / 2] & 0xffffff;
        DWORD corner = ((DWORD *)((BYTE *)lr.pBits + 4 * lr.Pitch))[4] & 0xffffff;
        ok = mid == 0xff0000 && corner == 0x0000ff;
        printf("D3D9DEMO: readback middle %06lx corner %06lx\n", (unsigned long)mid, (unsigned long)corner);
        IDirect3DSurface9_UnlockRect(sys);
    }
    if (sys)
        IDirect3DSurface9_Release(sys);
    IDirect3DSurface9_Release(rt);
    return ok;
}

int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 5;
    /* Proton's steam.exe starts a program on a new console: S4_OUT names a file for the
     * result lines instead (s4-test.sh) */
    const char *s4out = getenv("S4_OUT");
    if (s4out && *s4out) freopen(s4out, "a", stdout);
    setvbuf(stdout, NULL, _IONBF, 0);
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "d3d9demo";
    RegisterClassA(&wc);
    RECT r = { 0, 0, W, H };
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowA("d3d9demo", "Hydra D3D9 demo", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    IDirect3D9 *d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!d3d) {
        printf("D3D9DEMO: Direct3DCreate9 failed\n");
        return 2;
    }
    D3DADAPTER_IDENTIFIER9 id;
    IDirect3D9_GetAdapterIdentifier(d3d, 0, 0, &id);
    D3DPRESENT_PARAMETERS pp = { 0 };
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = W;
    pp.BackBufferHeight = H;
    pp.BackBufferCount = 1;
    pp.hDeviceWindow = hwnd;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
    IDirect3DDevice9 *dev = NULL;
    HRESULT hr = IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp, &dev);
    if (FAILED(hr)) {
        printf("D3D9DEMO: CreateDevice failed %08lx\n", (unsigned long)hr);
        return 2;
    }
    IDirect3DDevice9_SetRenderState(dev, D3DRS_CULLMODE, D3DCULL_NONE);
    IDirect3DDevice9_SetRenderState(dev, D3DRS_LIGHTING, FALSE);
    IDirect3DDevice9_SetFVF(dev, D3DFVF_XYZRHW | D3DFVF_DIFFUSE);
    LARGE_INTEGER f, t0, t;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    long frames = 0;
    int ok = -1;
    double el = 0;
    MSG msg;
    while (el < secs) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        float a = frames * 0.02f;
        struct vtx v[3];
        for (int i = 0; i < 3; i++) {
            v[i].x = W / 2 + 200 * cosf(a + i * 2.0944f);
            v[i].y = H / 2 + 200 * sinf(a + i * 2.0944f);
            v[i].z = 0.5f;
            v[i].rhw = 1.0f;
            v[i].c = 0xffff0000;
        }
        IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, 0xff0000ff, 1.0f, 0);
        IDirect3DDevice9_BeginScene(dev);
        IDirect3DDevice9_DrawPrimitiveUP(dev, D3DPT_TRIANGLELIST, 1, v, sizeof(struct vtx));
        IDirect3DDevice9_EndScene(dev);
        if (ok < 0)
            ok = check(dev);
        IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL);
        frames++;
        QueryPerformanceCounter(&t);
        el = (double)(t.QuadPart - t0.QuadPart) / f.QuadPart;
    }
    printf("D3D9DEMO: %d-bit adapter \"%s\" frames %ld in %.1f s = %.1f fps, readback %s\n", (int)sizeof(void *) * 8, id.Description, frames, el, frames / el, ok > 0 ? "OK" : "FAIL");
    IDirect3DDevice9_Release(dev);
    IDirect3D9_Release(d3d);
    DestroyWindow(hwnd);
    return ok > 0 ? 0 : 1;
}
