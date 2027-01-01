/* w31-q: a small Direct3D 11 test program for Proton/Wine on Hydra (Steam stage S4).
 * GPL-3.0-only, part of Hydra. A window with a rotating triangle drawn by HLSL shaders
 * (compiled at start with d3dcompiler_47's D3DCompile), run for N seconds; the first frame
 * is copied to a staging texture and checked (the triangle's colour in the middle, the clear
 * colour in a corner). Prints one result line:
 *   D3D11DEMO: <bits>-bit adapter "<name>" feature level X frames F in S s = Y fps, readback OK|FAIL
 * Usage: d3d11demo.exe [seconds]   (exit code 0 only if the readback matched)
 */
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <stdio.h>
#include <stdlib.h>

#define W 640
#define H 480

static const char *src =
    "cbuffer C : register(b0) { float4 a; };\n"
    "float4 vs(uint id : SV_VertexID) : SV_Position {\n"
    "  float t = a.x + id * 2.0944;\n"
    "  return float4(0.6 * cos(t), 0.6 * sin(t) * 4.0 / 3.0, 0.5, 1.0);\n"
    "}\n"
    "float4 ps(float4 p : SV_Position) : SV_Target { return float4(1, 0, 0, 1); }\n";

typedef HRESULT(WINAPI *compile_fn)(const void *, SIZE_T, const char *, const D3D_SHADER_MACRO *, ID3DInclude *, const char *, const char *, UINT, UINT, ID3DBlob **, ID3DBlob **);

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_CLOSE) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

static ID3DBlob *compile(compile_fn fn, const char *entry, const char *target) {
    ID3DBlob *code = NULL, *err = NULL;
    HRESULT hr = fn(src, strlen(src), "demo", NULL, NULL, entry, target, 0, 0, &code, &err);
    if (FAILED(hr)) {
        printf("D3D11DEMO: D3DCompile %s failed %08lx: %s\n", entry, (unsigned long)hr, err ? (char *)ID3D10Blob_GetBufferPointer(err) : "");
        return NULL;
    }
    return code;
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
    wc.lpszClassName = "d3d11demo";
    RegisterClassA(&wc);
    RECT r = { 0, 0, W, H };
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowA("d3d11demo", "Hydra D3D11 demo", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    HMODULE dc = LoadLibraryA("d3dcompiler_47.dll");
    compile_fn fn = dc ? (compile_fn)GetProcAddress(dc, "D3DCompile") : NULL;
    if (!fn) {
        printf("D3D11DEMO: no D3DCompile in d3dcompiler_47.dll\n");
        return 2;
    }
    DXGI_SWAP_CHAIN_DESC sd = { 0 };
    sd.BufferDesc.Width = W;
    sd.BufferDesc.Height = H;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2;
    sd.OutputWindow = hwnd;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    D3D_FEATURE_LEVEL want[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0 }, got = 0;
    IDXGISwapChain *sc = NULL;
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, want, 3, D3D11_SDK_VERSION, &sd, &sc, &dev, &got, &ctx);
    if (FAILED(hr)) {
        printf("D3D11DEMO: D3D11CreateDeviceAndSwapChain failed %08lx\n", (unsigned long)hr);
        return 2;
    }
    char name[128] = "?";
    IDXGIDevice *xd = NULL;
    IDXGIAdapter *ad = NULL;
    if (SUCCEEDED(ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd)) && SUCCEEDED(IDXGIDevice_GetAdapter(xd, &ad))) {
        DXGI_ADAPTER_DESC d;
        IDXGIAdapter_GetDesc(ad, &d);
        WideCharToMultiByte(CP_UTF8, 0, d.Description, -1, name, sizeof name, NULL, NULL);
    }
    ID3DBlob *vsb = compile(fn, "vs", "vs_4_0"), *psb = compile(fn, "ps", "ps_4_0");
    if (!vsb || !psb)
        return 2;
    ID3D11VertexShader *vs;
    ID3D11PixelShader *ps;
    ID3D11Device_CreateVertexShader(dev, ID3D10Blob_GetBufferPointer(vsb), ID3D10Blob_GetBufferSize(vsb), NULL, &vs);
    ID3D11Device_CreatePixelShader(dev, ID3D10Blob_GetBufferPointer(psb), ID3D10Blob_GetBufferSize(psb), NULL, &ps);
    D3D11_BUFFER_DESC bd = { 16, D3D11_USAGE_DEFAULT, D3D11_BIND_CONSTANT_BUFFER, 0, 0, 0 };
    ID3D11Buffer *cb;
    ID3D11Device_CreateBuffer(dev, &bd, NULL, &cb);
    ID3D11Texture2D *bb;
    IDXGISwapChain_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb);
    ID3D11RenderTargetView *rtv;
    ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)bb, NULL, &rtv);
    D3D11_TEXTURE2D_DESC td;
    ID3D11Texture2D_GetDesc(bb, &td);
    td.Usage = D3D11_USAGE_STAGING;
    td.BindFlags = 0;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    td.MiscFlags = 0;
    ID3D11Texture2D *stage;
    ID3D11Device_CreateTexture2D(dev, &td, NULL, &stage);
    /* the triangle winds counter-clockwise: no culling (D3D11's default culls it) */
    D3D11_RASTERIZER_DESC rd = { 0 };
    rd.FillMode = D3D11_FILL_SOLID;
    rd.CullMode = D3D11_CULL_NONE;
    rd.DepthClipEnable = TRUE;
    ID3D11RasterizerState *rs;
    ID3D11Device_CreateRasterizerState(dev, &rd, &rs);
    D3D11_VIEWPORT vp = { 0, 0, W, H, 0, 1 };
    float clear[4] = { 0, 0, 1, 1 };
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
        float c[4] = { frames * 0.02f, 0, 0, 0 };
        ID3D11DeviceContext_UpdateSubresource(ctx, (ID3D11Resource *)cb, 0, NULL, c, 0, 0);
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
        ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);
        ID3D11DeviceContext_RSSetState(ctx, rs);
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, clear);
        ID3D11DeviceContext_IASetPrimitiveTopology(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0);
        ID3D11DeviceContext_VSSetConstantBuffers(ctx, 0, 1, &cb);
        ID3D11DeviceContext_PSSetShader(ctx, ps, NULL, 0);
        ID3D11DeviceContext_Draw(ctx, 3, 0);
        if (ok < 0) {
            D3D11_MAPPED_SUBRESOURCE m;
            ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)stage, (ID3D11Resource *)bb);
            ok = 0;
            if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)stage, 0, D3D11_MAP_READ, 0, &m))) {
                UINT mid = ((UINT *)((BYTE *)m.pData + (H / 2) * m.RowPitch))[W / 2];
                UINT corner = ((UINT *)((BYTE *)m.pData + 4 * m.RowPitch))[4];
                ok = mid == 0xff0000ff && corner == 0xffff0000; /* RGBA bytes, little-endian */
                printf("D3D11DEMO: readback middle %08x corner %08x\n", mid, corner);
                ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)stage, 0);
            }
        }
        IDXGISwapChain_Present(sc, 0, 0);
        frames++;
        QueryPerformanceCounter(&t);
        el = (double)(t.QuadPart - t0.QuadPart) / f.QuadPart;
    }
    printf("D3D11DEMO: %d-bit adapter \"%s\" feature level %x frames %ld in %.1f s = %.1f fps, readback %s\n", (int)sizeof(void *) * 8, name, (unsigned)got, frames, el, frames / el, ok > 0 ? "OK" : "FAIL");
    IDXGISwapChain_Release(sc);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    DestroyWindow(hwnd);
    return ok > 0 ? 0 : 1;
}
