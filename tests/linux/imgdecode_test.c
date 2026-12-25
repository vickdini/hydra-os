// w27-f: where a large PNG's decode spends its time (the SDDM login background: the 5120x2880
// "Next" wallpaper, 8.3 MB file, 59 MB of 32-bit pixels, took 3-5 s to appear on the NUC).
// Phases, each timed (ms, CLOCK_MONOTONIC) and also as CPU time (user/system, getrusage):
//   read     the file into memory
//   decode   libpng: rows of RGBA (what QImage's PNG reader does with libpng)
//   scale    a box-filter downscale to 1920x1080 (as a smooth scale)
// and the memory paths a decoder's big buffers take:
//   mmapfault  mmap 64 MiB anonymous + first touch of every page (fresh zeroed pages)
//   memset     64 MiB again (pages present)
//   memcpy     64 MiB to another present buffer
//   malloc     malloc(59 MiB) + touch + free, 5 times (glibc: mmap/munmap each time)
//   munmap     unmapping 64 MiB of touched pages
// Build (Ubuntu 26.04 root, libpng16):  gcc -O2 -o imgdecode imgdecode_test.c -lpng
// Run:  ./imgdecode FILE.png [rounds]   (prints one line per phase: "phase ms user sys")
// Without a file it makes a 5120x2880 test PNG first (/tmp/imgdecode-test.png).
#include <png.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <time.h>
#include <stdint.h>

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
static void cpu(double *u, double *s) {
    struct rusage r;
    getrusage(RUSAGE_SELF, &r);
    *u = r.ru_utime.tv_sec * 1e3 + r.ru_utime.tv_usec / 1e3;
    *s = r.ru_stime.tv_sec * 1e3 + r.ru_stime.tv_usec / 1e3;
}
static long minflt(void) {
    struct rusage r;
    getrusage(RUSAGE_SELF, &r);
    return r.ru_minflt;
}

struct phase { double t, u, s; long f; };
static struct phase begin(void) { struct phase p; p.t = now_ms(); cpu(&p.u, &p.s); p.f = minflt(); return p; }
static void end(const char *name, struct phase p) {
    double t = now_ms(), u, s;
    cpu(&u, &s);
    printf("%-10s %8.1f ms  user %7.1f  sys %7.1f  minflt %ld\n", name, t - p.t, u - p.u, s - p.s, minflt() - p.f);
    fflush(stdout);
}

static int make_png(const char *path, int w, int h) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    png_structp p = png_create_write_struct(PNG_LIBPNG_VER_STRING, 0, 0, 0);
    png_infop i = png_create_info_struct(p);
    if (setjmp(png_jmpbuf(p))) { fclose(f); return -1; }
    png_init_io(p, f);
    png_set_IHDR(p, i, w, h, 8, PNG_COLOR_TYPE_RGB, PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
    png_write_info(p, i);
    unsigned char *row = malloc(w * 3);
    uint32_t x = 12345;
    for (int y = 0; y < h; y++) {
        for (int c = 0; c < w; c++) {
            x = x * 1103515245u + 12345u;
            // smooth gradients with some noise: compresses about like a photo-ish wallpaper
            row[c * 3] = (unsigned char)((c * 255 / w) + ((x >> 16) & 7));
            row[c * 3 + 1] = (unsigned char)((y * 255 / h) + ((x >> 20) & 7));
            row[c * 3 + 2] = (unsigned char)(((c + y) * 127 / (w + h)) + ((x >> 24) & 15));
        }
        png_write_row(p, row);
    }
    png_write_end(p, 0);
    png_destroy_write_struct(&p, &i);
    free(row);
    fclose(f);
    return 0;
}

struct mem { const unsigned char *d; size_t n, at; };
static void rd(png_structp p, png_bytep out, png_size_t n) {
    struct mem *m = png_get_io_ptr(p);
    if (m->at + n > m->n) png_error(p, "short");
    memcpy(out, m->d + m->at, n);
    m->at += n;
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/tmp/imgdecode-test.png";
    int rounds = argc > 2 ? atoi(argv[2]) : 2;
    if (argc < 2) {
        double t = now_ms();
        if (make_png(path, 5120, 2880)) { printf("FAIL cannot write %s\n", path); return 1; }
        printf("made %s in %.0f ms\n", path, now_ms() - t);
    }
    for (int r = 0; r < rounds; r++) {
        printf("-- round %d\n", r + 1);
        struct phase ph = begin();
        FILE *f = fopen(path, "rb");
        if (!f) { printf("FAIL cannot open %s\n", path); return 1; }
        fseek(f, 0, SEEK_END);
        size_t n = ftell(f);
        fseek(f, 0, SEEK_SET);
        unsigned char *file = malloc(n);
        if (fread(file, 1, n, f) != n) { printf("FAIL short read\n"); return 1; }
        fclose(f);
        end("read", ph);

        ph = begin();
        png_structp p = png_create_read_struct(PNG_LIBPNG_VER_STRING, 0, 0, 0);
        png_infop i = png_create_info_struct(p);
        if (setjmp(png_jmpbuf(p))) { printf("FAIL decode\n"); return 1; }
        struct mem m = {file, n, 0};
        png_set_read_fn(p, &m, rd);
        png_read_info(p, i);
        int w = png_get_image_width(p, i), h = png_get_image_height(p, i);
        png_set_expand(p);
        png_set_strip_16(p);
        png_set_filler(p, 0xff, PNG_FILLER_AFTER);
        png_read_update_info(p, i);
        size_t stride = (size_t)w * 4;
        unsigned char *pix = malloc(stride * h); // one big block, as QImage's
        png_bytep *rows = malloc(sizeof(png_bytep) * h);
        for (int y = 0; y < h; y++) rows[y] = pix + y * stride;
        png_read_image(p, rows);
        png_destroy_read_struct(&p, &i, 0);
        end("decode", ph);
        printf("           %dx%d, %zu bytes of file, %zu of pixels\n", w, h, n, stride * h);

        ph = begin();
        int ow = 1920, oh = 1080;
        unsigned char *out = malloc((size_t)ow * oh * 4);
        for (int y = 0; y < oh; y++) {
            int y0 = y * h / oh, y1 = (y + 1) * h / oh;
            for (int x = 0; x < ow; x++) {
                int x0 = x * w / ow, x1 = (x + 1) * w / ow;
                unsigned s[4] = {0, 0, 0, 0}, k = 0;
                for (int yy = y0; yy < y1; yy++)
                    for (int xx = x0; xx < x1; xx++, k++)
                        for (int c = 0; c < 4; c++) s[c] += pix[yy * stride + xx * 4 + c];
                for (int c = 0; c < 4; c++) out[(y * ow + x) * 4 + c] = k ? s[c] / k : 0;
            }
        }
        end("scale", ph);
        volatile unsigned sink = out[12345];
        (void)sink;
        free(out);
        free(rows);
        free(pix);
        free(file);
    }
    size_t big = 64u << 20;
    for (int r = 0; r < rounds; r++) {
        struct phase ph = begin();
        unsigned char *a = mmap(0, big, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (size_t o = 0; o < big; o += 4096) a[o] = 1;
        end("mmapfault", ph);
        ph = begin();
        memset(a, 7, big);
        end("memset", ph);
        unsigned char *b = mmap(0, big, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memset(b, 1, big);
        ph = begin();
        memcpy(b, a, big);
        end("memcpy", ph);
        ph = begin();
        munmap(a, big);
        munmap(b, big);
        end("munmap", ph);
        ph = begin();
        for (int k = 0; k < 5; k++) {
            unsigned char *c = malloc(59u << 20);
            for (size_t o = 0; o < (59u << 20); o += 4096) c[o] = 1;
            free(c);
        }
        end("malloc5", ph);
    }
    printf("IMGDECODE DONE\n");
    return 0;
}
