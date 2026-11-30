/* Group FW (wave 13): a simple GDI frame-rate test for comparing FreeBSD's Wine with the
 * Linux Wine on Hydra (same program, same machine). A 480x360 window; each frame draws a
 * moving square and a text line into a memory bitmap (FillRect, Ellipse, TextOut) and
 * copies it to the window (BitBlt), as fast as the message loop allows, for N seconds
 * (argument, default 10). Prints "FWGDI <bits> frames <n> seconds <s> fps <f>" and writes the
 * same line to %TEMP%\fwgdi.txt, then exits.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

#define W 480
#define H 360

static HDC mem;
static HBITMAP bmp;
static long frames;

static void draw(HWND hwnd)
{
    RECT r = { 0, 0, W, H };
    FillRect(mem, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
    int x = (int)(frames * 4 % (W - 60));
    int y = (int)(frames * 3 % (H - 60));
    HBRUSH b = CreateSolidBrush(RGB(30, 90, 200));
    RECT sq = { x, y, x + 60, y + 60 };
    FillRect(mem, &sq, b);
    DeleteObject(b);
    Ellipse(mem, W - x - 60, y, W - x, y + 60);
    char text[64];
    int n = snprintf(text, sizeof(text), "frame %ld", frames);
    TextOutA(mem, 10, 10, text, n);
    HDC dc = GetDC(hwnd);
    BitBlt(dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    ReleaseDC(hwnd, dc);
    frames++;
}

static LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int main(int argc, char **argv)
{
    int bits = (int)sizeof(void *) * 8;
    double secs = argc > 1 ? atof(argv[1]) : 10;
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "fwgdi";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    RegisterClassA(&wc);
    RECT wr = { 0, 0, W, H };
    AdjustWindowRect(&wr, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowA("fwgdi", "fwgdi", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, wr.right - wr.left, wr.bottom - wr.top, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) {
        printf("FWGDI %d FAIL window\n", bits);
        return 1;
    }
    HDC dc = GetDC(hwnd);
    mem = CreateCompatibleDC(dc);
    bmp = CreateCompatibleBitmap(dc, W, H);
    SelectObject(mem, bmp);
    ReleaseDC(hwnd, dc);

    LARGE_INTEGER fq, t0, t;
    QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&t0);
    double el = 0;
    MSG m;
    while (el < secs) {
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT)
                goto out;
            TranslateMessage(&m);
            DispatchMessageA(&m);
        }
        draw(hwnd);
        QueryPerformanceCounter(&t);
        el = (double)(t.QuadPart - t0.QuadPart) / (double)fq.QuadPart;
    }
out:;
    char line[128];
    snprintf(line, sizeof(line), "FWGDI %d frames %ld seconds %.2f fps %.1f\n", bits, frames, el, el > 0 ? frames / el : 0.0);
    fputs(line, stdout);
    fflush(stdout);
    char path[MAX_PATH], tmp[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(path, sizeof(path), "%sfwgdi.txt", tmp);
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(line, f);
        fclose(f);
    }
    DestroyWindow(hwnd);
    return 0;
}
