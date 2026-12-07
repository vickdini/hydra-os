/* i915gl: Mesa's crocus driver on Hydra's Intel render node (wave 14, Group R; NUC run A).
 * Built like eglvirgl (no headers needed: `gcc -O1 i915gl.c -ldl`). Opens an EGL display on
 * the surfaceless platform (Mesa picks the render node and, from its PCI ids, the driver),
 * makes an OpenGL ES 2 context and checks, each by reading pixels back:
 *   1. clears of a 64x64 renderbuffer (20 colours);
 *   2. a shader draw: a quad textured from a 2x2 texture (vertex and fragment shaders,
 *      vertex buffer, texture upload and sampling: the 3D pipeline end to end);
 *   3. big renderbuffers (128 to 2048 square; at 1024 cleared, cleared + finished, filled by
 *      a draw, scissor-cleared, read in bands, read through a PBO), every pixel checked, the
 *      wrong ones described (how many, what they hold, which rows and 64-byte lines).
 * Prints EGL's and GL's strings (what eglinfo -B / glxinfo -B would) and the times.
 * Markers: "I915GL PASS <renderer>" / "I915GL FAIL <why>", and "I915GL BASIC PASS" when
 * the clears and the draw passed on Haswell. The renderer must be Haswell's
 * (crocus: "... (HSW GT...)"), unless I915GL_ANY=1 is set (a virtual machine's virgl, to
 * check the program itself). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef void *EGLDisplay, *EGLContext, *EGLConfig;
typedef int EGLint;
typedef unsigned int GLenum, GLuint, GLbitfield;
typedef int GLint, GLsizei;
typedef float GLfloat;
typedef char GLchar;
typedef intptr_t GLsizeiptr;

#define EGL_PLATFORM_SURFACELESS_MESA 0x31DD
#define EGL_VENDOR 0x3053
#define EGL_VERSION 0x3054
#define EGL_EXTENSIONS 0x3055
#define EGL_CLIENT_APIS 0x308D
#define EGL_NONE 0x3038
#define EGL_OPENGL_ES_API 0x30A0
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES2_BIT 0x0004
#define GL_RENDERER 0x1F01
#define GL_VERSION 0x1F02
#define GL_VENDOR 0x1F00
#define GL_SHADING_LANGUAGE_VERSION 0x8B8C
#define GL_FRAMEBUFFER 0x8D40
#define GL_RENDERBUFFER 0x8D41
#define GL_RGBA8 0x8058
#define GL_COLOR_ATTACHMENT0 0x8CE0
#define GL_FRAMEBUFFER_COMPLETE 0x8CD5
#define GL_COLOR_BUFFER_BIT 0x4000
#define GL_RGBA 0x1908
#define GL_UNSIGNED_BYTE 0x1401
#define GL_FLOAT 0x1406
#define GL_TRIANGLE_STRIP 0x0005
#define GL_ARRAY_BUFFER 0x8892
#define GL_STATIC_DRAW 0x88E4
#define GL_VERTEX_SHADER 0x8B31
#define GL_FRAGMENT_SHADER 0x8B30
#define GL_COMPILE_STATUS 0x8B81
#define GL_LINK_STATUS 0x8B82
#define GL_TEXTURE_2D 0x0DE1
#define GL_TEXTURE0 0x84C0
#define GL_TEXTURE_MIN_FILTER 0x2801
#define GL_TEXTURE_MAG_FILTER 0x2800
#define GL_NEAREST 0x2600
#define GL_NO_ERROR 0
#define GL_SCISSOR_TEST 0x0C11
#define GL_PIXEL_PACK_BUFFER 0x88EB
#define GL_STREAM_READ 0x88E1
#define GL_MAP_READ_BIT 0x0001

#define LOAD(lib, name) name##_t name = (name##_t)dlsym(lib, #name)
#define GL(name) name##_t name = (name##_t)eglGetProcAddress(#name)

typedef EGLDisplay (*eglGetPlatformDisplay_t)(GLenum, void *, const intptr_t *);
typedef int (*eglInitialize_t)(EGLDisplay, EGLint *, EGLint *);
typedef int (*eglTerminate_t)(EGLDisplay);
typedef const char *(*eglQueryString_t)(EGLDisplay, EGLint);
typedef int (*eglBindAPI_t)(GLenum);
typedef int (*eglChooseConfig_t)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
typedef EGLContext (*eglCreateContext_t)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
typedef int (*eglDestroyContext_t)(EGLDisplay, EGLContext);
typedef int (*eglMakeCurrent_t)(EGLDisplay, void *, void *, EGLContext);
typedef void *(*eglGetProcAddress_t)(const char *);
typedef EGLint (*eglGetError_t)(void);
typedef const unsigned char *(*glGetString_t)(GLenum);
typedef GLenum (*glGetError_t)(void);
typedef void (*glGenFramebuffers_t)(GLsizei, GLuint *);
typedef void (*glBindFramebuffer_t)(GLenum, GLuint);
typedef void (*glGenRenderbuffers_t)(GLsizei, GLuint *);
typedef void (*glBindRenderbuffer_t)(GLenum, GLuint);
typedef void (*glRenderbufferStorage_t)(GLenum, GLenum, GLsizei, GLsizei);
typedef void (*glFramebufferRenderbuffer_t)(GLenum, GLenum, GLenum, GLuint);
typedef GLenum (*glCheckFramebufferStatus_t)(GLenum);
typedef void (*glViewport_t)(GLint, GLint, GLsizei, GLsizei);
typedef void (*glClearColor_t)(GLfloat, GLfloat, GLfloat, GLfloat);
typedef void (*glClear_t)(GLbitfield);
typedef void (*glReadPixels_t)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);
typedef void (*glFinish_t)(void);
typedef GLuint (*glCreateShader_t)(GLenum);
typedef void (*glShaderSource_t)(GLuint, GLsizei, const GLchar *const *, const GLint *);
typedef void (*glCompileShader_t)(GLuint);
typedef void (*glGetShaderiv_t)(GLuint, GLenum, GLint *);
typedef void (*glGetShaderInfoLog_t)(GLuint, GLsizei, GLsizei *, GLchar *);
typedef GLuint (*glCreateProgram_t)(void);
typedef void (*glAttachShader_t)(GLuint, GLuint);
typedef void (*glBindAttribLocation_t)(GLuint, GLuint, const GLchar *);
typedef void (*glLinkProgram_t)(GLuint);
typedef void (*glGetProgramiv_t)(GLuint, GLenum, GLint *);
typedef void (*glUseProgram_t)(GLuint);
typedef GLint (*glGetUniformLocation_t)(GLuint, const GLchar *);
typedef void (*glUniform1i_t)(GLint, GLint);
typedef void (*glGenBuffers_t)(GLsizei, GLuint *);
typedef void (*glBindBuffer_t)(GLenum, GLuint);
typedef void (*glBufferData_t)(GLenum, GLsizeiptr, const void *, GLenum);
typedef void (*glVertexAttribPointer_t)(GLuint, GLint, GLenum, unsigned char, GLsizei, const void *);
typedef void (*glEnableVertexAttribArray_t)(GLuint);
typedef void (*glDrawArrays_t)(GLenum, GLint, GLsizei);
typedef void (*glGenTextures_t)(GLsizei, GLuint *);
typedef void (*glBindTexture_t)(GLenum, GLuint);
typedef void (*glActiveTexture_t)(GLenum);
typedef void (*glTexParameteri_t)(GLenum, GLenum, GLint);
typedef void (*glTexImage2D_t)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void *);
typedef void (*glScissor_t)(GLint, GLint, GLsizei, GLsizei);
typedef void (*glEnable_t)(GLenum);
typedef void (*glDisable_t)(GLenum);
typedef void (*glUniform4f_t)(GLint, GLfloat, GLfloat, GLfloat, GLfloat);
typedef void *(*glMapBufferRange_t)(GLenum, intptr_t, GLsizeiptr, GLbitfield);
typedef unsigned char (*glUnmapBuffer_t)(GLenum);
typedef void (*glUniform1f_t)(GLint, GLfloat);
typedef void (*glGenerateMipmap_t)(GLenum);
typedef void (*glDeleteTextures_t)(GLsizei, const GLuint *);

static double ms_since(struct timespec *t0) {
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    return (t1.tv_sec - t0->tv_sec) * 1e3 + (t1.tv_nsec - t0->tv_nsec) / 1e6;
}

static int near(const unsigned char *px, int r, int g, int b) {
    return abs(px[0] - r) <= 2 && abs(px[1] - g) <= 2 && abs(px[2] - b) <= 2 && px[3] == 255;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    void *egl = dlopen("libEGL.so.1", RTLD_NOW);
    if (!egl) { printf("I915GL FAIL no libEGL: %s\n", dlerror()); return 1; }
    LOAD(egl, eglGetPlatformDisplay); LOAD(egl, eglInitialize); LOAD(egl, eglTerminate); LOAD(egl, eglQueryString); LOAD(egl, eglBindAPI);
    LOAD(egl, eglChooseConfig); LOAD(egl, eglCreateContext); LOAD(egl, eglDestroyContext); LOAD(egl, eglMakeCurrent); LOAD(egl, eglGetProcAddress); LOAD(egl, eglGetError);
    if (!eglGetPlatformDisplay) { printf("I915GL FAIL no eglGetPlatformDisplay\n"); return 1; }
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    EGLDisplay d = eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, NULL, NULL);
    EGLint maj = 0, min = 0;
    if (!d || !eglInitialize(d, &maj, &min)) { printf("I915GL FAIL eglInitialize (error %#x)\n", eglGetError()); return 1; }
    printf("[i915gl] EGL %d.%d, vendor %s, version %s, APIs %s (%.1f ms)\n", maj, min, eglQueryString(d, EGL_VENDOR), eglQueryString(d, EGL_VERSION), eglQueryString(d, EGL_CLIENT_APIS), ms_since(&t0));
    printf("[i915gl] EGL extensions: %s\n", eglQueryString(d, EGL_EXTENSIONS));
    eglBindAPI(EGL_OPENGL_ES_API);
    EGLint attrs[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE};
    EGLConfig cfg = NULL;
    EGLint n = 0;
    eglChooseConfig(d, attrs, &cfg, 1, &n);
    EGLint cattrs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLContext c = eglCreateContext(d, n ? cfg : NULL, NULL, cattrs);
    if (!c || !eglMakeCurrent(d, NULL, NULL, c)) { printf("I915GL FAIL context (error %#x, %d configs)\n", eglGetError(), n); return 1; }
    GL(glGetString); GL(glGetError); GL(glGenFramebuffers); GL(glBindFramebuffer); GL(glGenRenderbuffers); GL(glBindRenderbuffer); GL(glRenderbufferStorage);
    GL(glFramebufferRenderbuffer); GL(glCheckFramebufferStatus); GL(glViewport); GL(glClearColor); GL(glClear); GL(glReadPixels); GL(glFinish);
    GL(glCreateShader); GL(glShaderSource); GL(glCompileShader); GL(glGetShaderiv); GL(glGetShaderInfoLog); GL(glCreateProgram); GL(glAttachShader);
    GL(glBindAttribLocation); GL(glLinkProgram); GL(glGetProgramiv); GL(glUseProgram); GL(glGetUniformLocation); GL(glUniform1i);
    GL(glGenBuffers); GL(glBindBuffer); GL(glBufferData); GL(glVertexAttribPointer); GL(glEnableVertexAttribArray); GL(glDrawArrays);
    GL(glGenTextures); GL(glBindTexture); GL(glActiveTexture); GL(glTexParameteri); GL(glTexImage2D);
    GL(glScissor); GL(glEnable); GL(glDisable); GL(glUniform4f); GL(glMapBufferRange); GL(glUnmapBuffer); GL(glUniform1f); GL(glDeleteTextures); GL(glGenerateMipmap);
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    printf("[i915gl] GL_VENDOR %s\n[i915gl] GL_RENDERER %s\n[i915gl] GL_VERSION %s\n[i915gl] GLSL %s\n", glGetString(GL_VENDOR), renderer, glGetString(GL_VERSION), glGetString(GL_SHADING_LANGUAGE_VERSION));
    char why[256] = "";

    /* 1. clears */
    GLuint fb, rb;
    glGenFramebuffers(1, &fb);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glGenRenderbuffers(1, &rb);
    glBindRenderbuffer(GL_RENDERBUFFER, rb);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, 64, 64);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) { printf("I915GL FAIL framebuffer incomplete\n"); return 1; }
    glViewport(0, 0, 64, 64);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int bad = 0;
    for (int i = 0; i < 20; i++) {
        float g = i / 20.0f;
        glClearColor(0.25f, g, 0.75f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        unsigned char px[4] = {0};
        glReadPixels(10, 10, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        int want = (int)(g * 255 + 0.5f);
        if (!near(px, 64, want, 191)) {
            printf("[i915gl] clear %d: pixel %u,%u,%u,%u (want 64,%d,191,255)\n", i, px[0], px[1], px[2], px[3], want);
            bad++;
        }
    }
    printf("[i915gl] test clears: %s; 20 clears + read backs in %.1f ms\n", bad ? "FAIL" : "PASS", ms_since(&t0));
    if (bad) strcat(why, "clears; ");

    /* 2. a textured quad through shaders */
    static const char *vs = "attribute vec2 pos; varying vec2 uv; void main() { uv = pos * 0.5 + 0.5; gl_Position = vec4(pos, 0.0, 1.0); }";
    static const char *fs = "precision mediump float; varying vec2 uv; uniform sampler2D tex; void main() { gl_FragColor = texture2D(tex, uv); }";
    clock_gettime(CLOCK_MONOTONIC, &t0);
    GLuint sh[2] = {glCreateShader(GL_VERTEX_SHADER), glCreateShader(GL_FRAGMENT_SHADER)};
    const char *src[2] = {vs, fs};
    int draw_ok = 1;
    for (int i = 0; i < 2; i++) {
        glShaderSource(sh[i], 1, &src[i], NULL);
        glCompileShader(sh[i]);
        GLint ok = 0;
        glGetShaderiv(sh[i], GL_COMPILE_STATUS, &ok);
        if (!ok) {
            char log[512] = "";
            glGetShaderInfoLog(sh[i], sizeof log, NULL, log);
            printf("[i915gl] shader %d does not compile: %s\n", i, log);
            draw_ok = 0;
        }
    }
    GLuint prog = glCreateProgram();
    glAttachShader(prog, sh[0]);
    glAttachShader(prog, sh[1]);
    glBindAttribLocation(prog, 0, "pos");
    glLinkProgram(prog);
    GLint linked = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &linked);
    if (!linked) { printf("[i915gl] the program does not link\n"); draw_ok = 0; }
    double compile_ms = ms_since(&t0);
    if (draw_ok) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        glUseProgram(prog);
        static const unsigned char texels[16] = {255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255};
        GLuint tex;
        glGenTextures(1, &tex);
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, tex);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 2, 2, 0, GL_RGBA, GL_UNSIGNED_BYTE, texels);
        glUniform1i(glGetUniformLocation(prog, "tex"), 0);
        static const float quad[8] = {-1, -1, 1, -1, -1, 1, 1, 1};
        GLuint vb;
        glGenBuffers(1, &vb);
        glBindBuffer(GL_ARRAY_BUFFER, vb);
        glBufferData(GL_ARRAY_BUFFER, sizeof quad, quad, GL_STATIC_DRAW);
        glVertexAttribPointer(0, 2, GL_FLOAT, 0, 0, 0);
        glEnableVertexAttribArray(0);
        glClearColor(0, 0, 0, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        /* bottom-left red, bottom-right green, top-left blue, top-right white */
        static const int at[4][2] = {{16, 16}, {48, 16}, {16, 48}, {48, 48}};
        static const int want[4][3] = {{255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {255, 255, 255}};
        for (int i = 0; i < 4; i++) {
            unsigned char px[4] = {0};
            glReadPixels(at[i][0], at[i][1], 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
            if (!near(px, want[i][0], want[i][1], want[i][2])) {
                printf("[i915gl] draw: pixel %d,%d is %u,%u,%u,%u (want %d,%d,%d,255)\n", at[i][0], at[i][1], px[0], px[1], px[2], px[3], want[i][0], want[i][1], want[i][2]);
                draw_ok = 0;
            }
        }
        printf("[i915gl] test draw: %s; shaders compiled in %.1f ms, textured quad drawn and read in %.1f ms (GL error %#x)\n", draw_ok ? "PASS" : "FAIL", compile_ms, ms_since(&t0), glGetError());
    } else {
        printf("[i915gl] test draw: FAIL (no program)\n");
    }
    if (!draw_ok) strcat(why, "draw; ");

    /* 3. big buffers, every pixel checked (NUC run A3: 1640 of 2560 samples wrong at
     * 1024x1024 while the small tests passed; this says where and what). */
    static const char *cvs = "attribute vec2 pos; void main() { gl_Position = vec4(pos, 0.0, 1.0); }";
    static const char *cfs = "precision mediump float; uniform vec4 col; void main() { gl_FragColor = col; }";
    GLuint cp = glCreateProgram();
    const char *csrc[2] = {cvs, cfs};
    GLenum ctype[2] = {GL_VERTEX_SHADER, GL_FRAGMENT_SHADER};
    for (int i = 0; i < 2; i++) {
        GLuint s = glCreateShader(ctype[i]);
        glShaderSource(s, 1, &csrc[i], NULL);
        glCompileShader(s);
        glAttachShader(cp, s);
    }
    glBindAttribLocation(cp, 0, "pos");
    glLinkProgram(cp);
    static const GLfloat quad[] = {-1, -1, 1, -1, -1, 1, 1, 1};
    GLuint qb;
    glGenBuffers(1, &qb);
    unsigned char *all = malloc(2048 * 2048 * 4);
    int big_ok = all != NULL;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* variants: 0 clear; 1 clear + glFinish; 2 a drawn fill (not a fast clear); 3 a scissored
     * clear (slow); 4 clear, read back in 64-row bands; 5 clear, read through a PBO */
    static const char *vname[] = {"clear", "clear+finish", "drawn fill", "scissored clear", "banded read", "PBO read"};
    static const int sizes[] = {1024, 128, 256, 512, 2048};
    int prev_r = -1, prev_b = -1, total_wrong = 0;
    for (int si = 0; si < 5 && all; si++) {
        int S = sizes[si];
        GLuint fb2, rb2;
        glGenFramebuffers(1, &fb2);
        glBindFramebuffer(GL_FRAMEBUFFER, fb2);
        glGenRenderbuffers(1, &rb2);
        glBindRenderbuffer(GL_RENDERBUFFER, rb2);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, S, S);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb2);
        if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
            printf("[i915gl] big %d: no framebuffer\n", S);
            big_ok = 0;
            continue;
        }
        glViewport(0, 0, S, S);
        int nv = S == 1024 ? 6 : 1, frames = S == 1024 ? 4 : 1;
        for (int v = 0; v < nv; v++) {
            for (int f = 0; f < frames; f++) {
                int k = v * frames + f + si * 7;
                float fr = (k % 10) / 10.0f, fb = 1.0f - fr;
                int r = (int)(fr * 255 + 0.5f), b = (int)(fb * 255 + 0.5f);
                int rows = S;
                if (v == 2) {
                    glUseProgram(cp);
                    glBindBuffer(GL_ARRAY_BUFFER, qb);
                    glBufferData(GL_ARRAY_BUFFER, sizeof quad, quad, GL_STATIC_DRAW);
                    glVertexAttribPointer(0, 2, GL_FLOAT, 0, 0, 0);
                    glEnableVertexAttribArray(0);
                    glUniform4f(glGetUniformLocation(cp, "col"), fr, 0.5f, fb, 1.0f);
                    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
                } else {
                    glClearColor(fr, 0.5f, fb, 1.0f);
                    if (v == 3) {
                        glEnable(GL_SCISSOR_TEST);
                        glScissor(0, 0, S, S - 1);
                        rows = S - 1;
                    }
                    glClear(GL_COLOR_BUFFER_BIT);
                    if (v == 3) glDisable(GL_SCISSOR_TEST);
                }
                if (v == 1) glFinish();
                memset(all, 0x11, (size_t)S * S * 4);
                if (v == 4) {
                    for (int y = 0; y < S; y += 64) glReadPixels(0, y, S, 64, GL_RGBA, GL_UNSIGNED_BYTE, all + (size_t)y * S * 4);
                } else if (v == 5 && glMapBufferRange) {
                    GLuint pb;
                    glGenBuffers(1, &pb);
                    glBindBuffer(GL_PIXEL_PACK_BUFFER, pb);
                    glBufferData(GL_PIXEL_PACK_BUFFER, (GLsizeiptr)S * S * 4, NULL, GL_STREAM_READ);
                    glReadPixels(0, 0, S, S, GL_RGBA, GL_UNSIGNED_BYTE, 0);
                    void *m = glMapBufferRange(GL_PIXEL_PACK_BUFFER, 0, (GLsizeiptr)S * S * 4, GL_MAP_READ_BIT);
                    if (m) memcpy(all, m, (size_t)S * S * 4);
                    if (m) glUnmapBuffer(GL_PIXEL_PACK_BUFFER);
                    glBindBuffer(GL_PIXEL_PACK_BUFFER, 0);
                } else {
                    glReadPixels(0, 0, S, S, GL_RGBA, GL_UNSIGNED_BYTE, all);
                }
                /* every pixel: how many wrong, what they hold, where (rows = 4 KiB pages of the
                 * read-back at 1024 wide; 64-byte lines = 16 pixels) */
                int wrong = 0, stale = 0, fill = 0, zero = 0, rows_bad = 0, rows_full = 0, lines_part = 0;
                int fx = -1, fy = -1, lx = -1, ly = -1;
                unsigned fv = 0, lv = 0;
                char ranges[160] = "";
                int rs = -1;
                for (int y = 0; y < rows; y++) {
                    int rw = 0;
                    for (int x = 0; x < S; x++) {
                        unsigned char *p = all + ((size_t)y * S + x) * 4;
                        if (near(p, r, 128, b)) continue;
                        rw++;
                        unsigned val = p[0] | p[1] << 8 | p[2] << 16 | (unsigned)p[3] << 24;
                        if (prev_r >= 0 && near(p, prev_r, 128, prev_b)) stale++;
                        else if (val == 0x11111111) fill++;
                        else if (val == 0) zero++;
                        if (fx < 0) { fx = x; fy = y; fv = val; }
                        lx = x; ly = y; lv = val;
                    }
                    for (int x0 = 0; x0 < S; x0 += 16) {
                        int w16 = 0;
                        for (int x = x0; x < x0 + 16; x++) if (!near(all + ((size_t)y * S + x) * 4, r, 128, b)) w16++;
                        if (w16 && w16 < 16) lines_part++;
                    }
                    wrong += rw;
                    if (rw) rows_bad++;
                    if (rw == S) rows_full++;
                    if (rw && rs < 0) rs = y;
                    if ((!rw || y == rows - 1) && rs >= 0) {
                        int ye = rw ? y : y - 1;
                        if (strlen(ranges) < 120) sprintf(ranges + strlen(ranges), "%d-%d ", rs, ye);
                        rs = -1;
                    }
                }
                total_wrong += wrong;
                if (wrong || f == 0)
                    printf("[i915gl] big %dx%d %s #%d: %d wrong of %d (old colour %d, never written %d, zero %d, other %d); rows with wrong %d (whole %d) [%s]; 64-byte lines partly wrong %d; first %d,%d=%08x last %d,%d=%08x (want %02x80%02xff)\n",
                           S, S, vname[v], f, wrong, rows * S, stale, fill, zero, wrong - stale - fill - zero, rows_bad, rows_full, ranges, lines_part, fx, fy, fv, lx, ly, lv, r, b);
                prev_r = r;
                prev_b = b;
            }
        }
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
    }
    big_ok = big_ok && total_wrong == 0;
    printf("[i915gl] test big: %s; buffers 128..2048 square, 6 ways at 1024, every pixel read back, in %.1f ms (%d wrong pixels)\n", big_ok ? "PASS" : "FAIL", ms_since(&t0), total_wrong);
    free(all);
    if (!big_ok) strcat(why, "big; ");
    /* 4. a picture where every pixel says where it is (red, green: x, y low bytes; blue: their
     * high nibbles), drawn by a shader and uploaded as a texture then drawn, read back whole: a
     * tiling, swizzling or placement error shows as a pixel holding another pixel's place. */
    static const char *pfs = "precision highp float; void main() { vec2 c = floor(gl_FragCoord.xy); vec2 lo = mod(c, 256.0); vec2 hi = mod(floor(c / 256.0), 16.0); gl_FragColor = vec4(lo.x / 255.0, lo.y / 255.0, (hi.x + hi.y * 16.0) / 255.0, 1.0); }";
    static const char *tfs = "precision highp float; uniform sampler2D tex; uniform float size; void main() { gl_FragColor = texture2D(tex, gl_FragCoord.xy / size); }";
    GLuint pp[2];
    const char *pfsrc[2] = {pfs, tfs};
    for (int k = 0; k < 2; k++) {
        pp[k] = glCreateProgram();
        const char *s2[2] = {cvs, pfsrc[k]};
        for (int i = 0; i < 2; i++) {
            GLuint s = glCreateShader(ctype[i]);
            glShaderSource(s, 1, &s2[i], NULL);
            glCompileShader(s);
            glAttachShader(pp[k], s);
        }
        glBindAttribLocation(pp[k], 0, "pos");
        glLinkProgram(pp[k]);
    }
    int pat_wrong = 0;
    all = malloc(2048 * 2048 * 4);
    unsigned char *up = malloc(2048 * 2048 * 4);
    static const int psizes[] = {1024, 256, 2048};
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int si = 0; si < 3 && all && up; si++) {
        int S = psizes[si];
        GLuint fb2, rb2, tx = 0;
        glGenFramebuffers(1, &fb2);
        glBindFramebuffer(GL_FRAMEBUFFER, fb2);
        glGenRenderbuffers(1, &rb2);
        glBindRenderbuffer(GL_RENDERBUFFER, rb2);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, S, S);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb2);
        glViewport(0, 0, S, S);
        for (int k = 0; k < 2; k++) {
            glUseProgram(pp[k]);
            if (k == 1) {
                for (int y = 0; y < S; y++)
                    for (int x = 0; x < S; x++) {
                        unsigned char *q = up + ((size_t)y * S + x) * 4;
                        q[0] = x & 255; q[1] = y & 255; q[2] = ((x >> 8) & 15) | ((y >> 8) & 15) << 4; q[3] = 255;
                    }
                glGenTextures(1, &tx);
                glActiveTexture(GL_TEXTURE0);
                glBindTexture(GL_TEXTURE_2D, tx);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
                glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, S, S, 0, GL_RGBA, GL_UNSIGNED_BYTE, up);
                glUniform1i(glGetUniformLocation(pp[1], "tex"), 0);
                glUniform1f(glGetUniformLocation(pp[1], "size"), (float)S);
            }
            glBindBuffer(GL_ARRAY_BUFFER, qb);
            glBufferData(GL_ARRAY_BUFFER, sizeof quad, quad, GL_STATIC_DRAW);
            glVertexAttribPointer(0, 2, GL_FLOAT, 0, 0, 0);
            glEnableVertexAttribArray(0);
            glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
            memset(all, 0x11, (size_t)S * S * 4);
            glReadPixels(0, 0, S, S, GL_RGBA, GL_UNSIGNED_BYTE, all);
            int wrong = 0, shown = 0, rows_bad = 0;
            char where[400] = "";
            for (int y = 0; y < S; y++) {
                int rw = 0;
                for (int x = 0; x < S; x++) {
                    unsigned char *q = all + ((size_t)y * S + x) * 4;
                    if (q[0] == (x & 255) && q[1] == (y & 255) && q[2] == (((x >> 8) & 15) | ((y >> 8) & 15) << 4) && q[3] == 255) continue;
                    rw++;
                    if (shown < 6) {
                        unsigned val = q[0] | q[1] << 8 | q[2] << 16 | (unsigned)q[3] << 24;
                        sprintf(where + strlen(where), "%d,%d holds %d,%d (%08x); ", x, y, q[0] | (q[2] & 15) << 8, q[1] | (q[2] >> 4) << 8, val);
                        shown++;
                    }
                }
                wrong += rw;
                if (rw) rows_bad++;
            }
            pat_wrong += wrong;
            printf("[i915gl] pattern %dx%d %s: %d wrong of %d, rows with wrong %d%s%s\n",
                   S, S, k ? "uploaded texture, drawn" : "drawn by a shader", wrong, S * S, rows_bad, wrong ? "; " : "", where);
            glUseProgram(0);
        }
        if (tx) glDeleteTextures(1, &tx);
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
    }
    if (!all || !up) pat_wrong = -1;
    printf("[i915gl] test pattern: %s; position-coded pictures 256..2048, drawn and uploaded, in %.1f ms (%d wrong pixels)\n", pat_wrong ? "FAIL" : "PASS", ms_since(&t0), pat_wrong);
    free(up);
    free(all);
    if (pat_wrong) strcat(why, "pattern; ");

    /* 5. an icon as Plasma draws it (NUC run B: the 256x256 "Install Hydra" icon did not
     * show): a 256x256 texture, mipmaps made by the GPU, drawn at 48x48 */
    int mip_wrong = -1;
    unsigned char *icon = malloc(256 * 256 * 4);
    unsigned char *small = malloc(48 * 48 * 4);
    if (icon && small) {
        for (int k2 = 0; k2 < 256 * 256; k2++) { icon[k2 * 4] = 200; icon[k2 * 4 + 1] = 100; icon[k2 * 4 + 2] = 50; icon[k2 * 4 + 3] = 255; }
        GLuint fb3, rb3, tx3;
        glGenFramebuffers(1, &fb3);
        glBindFramebuffer(GL_FRAMEBUFFER, fb3);
        glGenRenderbuffers(1, &rb3);
        glBindRenderbuffer(GL_RENDERBUFFER, rb3);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, 48, 48);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb3);
        glViewport(0, 0, 48, 48);
        glClearColor(0, 0, 0, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        glGenTextures(1, &tx3);
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, tx3);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 256, 256, 0, GL_RGBA, GL_UNSIGNED_BYTE, icon);
        glGenerateMipmap(GL_TEXTURE_2D);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, 0x2703 /* LINEAR_MIPMAP_LINEAR */);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, 0x2601 /* LINEAR */);
        glUseProgram(pp[1]);
        glUniform1i(glGetUniformLocation(pp[1], "tex"), 0);
        glUniform1f(glGetUniformLocation(pp[1], "size"), 48.0f);
        glBindBuffer(GL_ARRAY_BUFFER, qb);
        glVertexAttribPointer(0, 2, GL_FLOAT, 0, 0, 0);
        glEnableVertexAttribArray(0);
        glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        glReadPixels(0, 0, 48, 48, GL_RGBA, GL_UNSIGNED_BYTE, small);
        mip_wrong = 0;
        unsigned firstv = 0;
        int fx2 = -1, fy2 = -1;
        for (int k2 = 0; k2 < 48 * 48; k2++)
            if (!near(small + k2 * 4, 200, 100, 50)) {
                if (!mip_wrong) { fx2 = k2 % 48; fy2 = k2 / 48; firstv = small[k2 * 4] | small[k2 * 4 + 1] << 8 | small[k2 * 4 + 2] << 16 | (unsigned)small[k2 * 4 + 3] << 24; }
                mip_wrong++;
            }
        printf("[i915gl] test mipmap: %s; a 256x256 texture with GPU-made mipmaps drawn at 48x48: %d wrong of 2304 (first %d,%d=%08x, want c86432ff, GL error %#x)\n",
               mip_wrong ? "FAIL" : "PASS", mip_wrong, fx2, fy2, firstv, glGetError());
        glDeleteTextures(1, &tx3);
        glUseProgram(0);
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
    }
    free(icon);
    free(small);
    if (mip_wrong) strcat(why, "mipmap; ");

    glFinish();
    eglMakeCurrent(d, NULL, NULL, NULL);
    eglDestroyContext(d, c);
    eglTerminate(d);

    const char *any = getenv("I915GL_ANY");
    int hsw = renderer && (strstr(renderer, "HSW") || strstr(renderer, "Haswell"));
    if (!hsw && !(any && *any == '1')) strcat(why, "not Haswell's renderer (crocus); ");
    /* the gate of NUC run B (KWin on the GPU) asks for this one: the small tests on Haswell */
    if (!bad && draw_ok && (hsw || (any && *any == '1'))) printf("I915GL BASIC PASS (clears, draw) %s\n", renderer);
    if (why[0]) {
        printf("I915GL FAIL %s(renderer %s)\n", why, renderer ? renderer : "none");
        return 1;
    }
    printf("I915GL PASS %s\n", renderer);
    return 0;
}
