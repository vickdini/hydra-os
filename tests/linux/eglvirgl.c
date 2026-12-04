/* eglvirgl: Mesa on the render node (wave 14, Group V). Loads the system's libEGL at run
 * time (no headers needed to build: `gcc -O1 eglvirgl.c -ldl`), opens an EGL display on
 * the surfaceless platform (Mesa picks the render node and its driver by the kernel's
 * name), makes an OpenGL ES 2 context, prints the renderer (virgl: "virgl (...)"), clears
 * a 64x64 renderbuffer and reads it back: the host's pixels through Mesa's virgl driver.
 * Marker: "EGLVIRGL PASS <renderer>" / "EGLVIRGL FAIL <why>". */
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

#define EGL_PLATFORM_SURFACELESS_MESA 0x31DD
#define EGL_VENDOR 0x3053
#define EGL_VERSION 0x3054
#define EGL_EXTENSIONS 0x3055
#define EGL_NONE 0x3038
#define EGL_OPENGL_ES_API 0x30A0
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES2_BIT 0x0004
#define EGL_SURFACE_TYPE 0x3033
#define EGL_PBUFFER_BIT 0x0001
#define GL_RENDERER 0x1F01
#define GL_VERSION 0x1F02
#define GL_VENDOR 0x1F00
#define GL_FRAMEBUFFER 0x8D40
#define GL_RENDERBUFFER 0x8D41
#define GL_RGBA4 0x8056
#define GL_RGB565 0x8D62
#define GL_RGBA8 0x8058
#define GL_COLOR_ATTACHMENT0 0x8CE0
#define GL_FRAMEBUFFER_COMPLETE 0x8CD5
#define GL_COLOR_BUFFER_BIT 0x4000
#define GL_RGBA 0x1908
#define GL_UNSIGNED_BYTE 0x1401

#define LOAD(lib, name) name##_t name = (name##_t)dlsym(lib, #name)
#define GL(name) name##_t name = (name##_t)eglGetProcAddress(#name)

typedef EGLDisplay (*eglGetPlatformDisplay_t)(GLenum, void *, const intptr_t *);
typedef int (*eglInitialize_t)(EGLDisplay, EGLint *, EGLint *);
typedef const char *(*eglQueryString_t)(EGLDisplay, EGLint);
typedef int (*eglBindAPI_t)(GLenum);
typedef int (*eglChooseConfig_t)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
typedef EGLContext (*eglCreateContext_t)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
typedef int (*eglMakeCurrent_t)(EGLDisplay, void *, void *, EGLContext);
typedef void *(*eglGetProcAddress_t)(const char *);
typedef EGLint (*eglGetError_t)(void);
typedef const unsigned char *(*glGetString_t)(GLenum);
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

int main(void) {
    void *egl = dlopen("libEGL.so.1", RTLD_NOW);
    if (!egl) { printf("EGLVIRGL FAIL no libEGL: %s\n", dlerror()); return 1; }
    LOAD(egl, eglGetPlatformDisplay); LOAD(egl, eglInitialize); LOAD(egl, eglQueryString); LOAD(egl, eglBindAPI);
    LOAD(egl, eglChooseConfig); LOAD(egl, eglCreateContext); LOAD(egl, eglMakeCurrent); LOAD(egl, eglGetProcAddress); LOAD(egl, eglGetError);
    if (!eglGetPlatformDisplay) { printf("EGLVIRGL FAIL no eglGetPlatformDisplay\n"); return 1; }
    EGLDisplay d = eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, NULL, NULL);
    EGLint maj = 0, min = 0;
    if (!d || !eglInitialize(d, &maj, &min)) { printf("EGLVIRGL FAIL eglInitialize (error %#x)\n", eglGetError()); return 1; }
    printf("[eglvirgl] EGL %d.%d, vendor %s, version %s\n", maj, min, eglQueryString(d, EGL_VENDOR), eglQueryString(d, EGL_VERSION));
    eglBindAPI(EGL_OPENGL_ES_API);
    EGLint attrs[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE};
    EGLConfig cfg = NULL;
    EGLint n = 0;
    eglChooseConfig(d, attrs, &cfg, 1, &n);
    EGLint cattrs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLContext c = eglCreateContext(d, n ? cfg : NULL, NULL, cattrs);
    if (!c || !eglMakeCurrent(d, NULL, NULL, c)) { printf("EGLVIRGL FAIL context (error %#x, %d configs)\n", eglGetError(), n); return 1; }
    GL(glGetString); GL(glGenFramebuffers); GL(glBindFramebuffer); GL(glGenRenderbuffers); GL(glBindRenderbuffer); GL(glRenderbufferStorage);
    GL(glFramebufferRenderbuffer); GL(glCheckFramebufferStatus); GL(glViewport); GL(glClearColor); GL(glClear); GL(glReadPixels);
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    printf("[eglvirgl] GL_VENDOR %s\n[eglvirgl] GL_RENDERER %s\n[eglvirgl] GL_VERSION %s\n", glGetString(GL_VENDOR), renderer, glGetString(GL_VERSION));
    GLuint fb, rb;
    glGenFramebuffers(1, &fb);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glGenRenderbuffers(1, &rb);
    glBindRenderbuffer(GL_RENDERBUFFER, rb);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, 64, 64);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) { printf("EGLVIRGL FAIL framebuffer incomplete\n"); return 1; }
    glViewport(0, 0, 64, 64);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int bad = 0;
    for (int i = 0; i < 20; i++) {
        float g = i / 20.0f;
        glClearColor(0.25f, g, 0.75f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        unsigned char px[4] = {0};
        glReadPixels(10, 10, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        int want = (int)(g * 255 + 0.5f);
        if (abs(px[0] - 64) > 2 || abs(px[1] - want) > 2 || abs(px[2] - 191) > 2 || px[3] != 255) {
            printf("[eglvirgl] frame %d: pixel %u,%u,%u,%u (want 64,%d,191,255)\n", i, px[0], px[1], px[2], px[3], want);
            bad++;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("[eglvirgl] 20 clears + read backs: %.1f ms\n", (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6);
    int virgl = renderer && strstr(renderer, "virgl") != NULL;
    if (bad || !virgl) {
        printf("EGLVIRGL FAIL %s%s\n", bad ? "wrong pixels; " : "", virgl ? "" : "not virgl");
        return 1;
    }
    printf("EGLVIRGL PASS %s\n", renderer);
    return 0;
}
