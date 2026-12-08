/* crocus_capture: drives Mesa's crocus (Haswell) through the paths KWin, Firefox and GL
 * programs use, so that the batches it builds can be captured on a host with Mesa's Intel
 * no-op drm-shim (patched to dump every execbuffer, see tools/crocus-capture.md) and replayed
 * through intel_gpu's batch checker (tests/host-w14-r, render_tests). Nothing here checks
 * pixels: the no-op shim never runs the GPU. Wave 14, Group R.
 *
 * Build (inside the Ubuntu root): gcc -O1 -Wall -o crocus_capture crocus_capture.c
 *   -lEGL -lGLESv2 -lgbm
 * Run: crocus_capture PHASE, one phase per process (each gets its own dump file):
 *   clear   colour/depth/stencil clears, scissored and partial clears
 *   draw    shaders, textures, mipmaps, blending, depth, indexed and instanced draws, UBOs
 *   blit    glBlitFramebuffer (same size, scaled, flipped), CopyTexSubImage, ReadPixels,
 *           PBO uploads and readbacks, CopyBufferSubData
 *   query   occlusion queries, fences, transform feedback
 *   compute a compute shader writing an SSBO, direct and indirect dispatch
 *   kwin    GBM surface + EGL window like KWin's DRM backend: textured, blended window quads,
 *           eglSwapBuffers, dma-buf export and import of a client texture (PRIME) */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl32.h>
#include <GLES2/gl2ext.h>
#include <fcntl.h>
#include <gbm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static EGLDisplay dpy;

static void die(const char *what)
{
    fprintf(stderr, "crocus_capture: %s (egl 0x%x gl 0x%x)\n", what, eglGetError(), glGetError());
    exit(1);
}

static GLuint shader(GLenum type, const char *src)
{
    GLuint s = glCreateShader(type);
    glShaderSource(s, 1, &src, NULL);
    glCompileShader(s);
    GLint ok = 0;
    glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[1024];
        glGetShaderInfoLog(s, sizeof log, NULL, log);
        fprintf(stderr, "%s\n", log);
        die("shader");
    }
    return s;
}

static GLuint program(const char *vs, const char *fs)
{
    GLuint p = glCreateProgram();
    glAttachShader(p, shader(GL_VERTEX_SHADER, vs));
    glAttachShader(p, shader(GL_FRAGMENT_SHADER, fs));
    glLinkProgram(p);
    GLint ok = 0;
    glGetProgramiv(p, GL_LINK_STATUS, &ok);
    if (!ok)
        die("link");
    return p;
}

static void context(EGLConfig *cfg_out, int window)
{
    EGLint major, minor;
    if (!eglInitialize(dpy, &major, &minor))
        die("eglInitialize");
    eglBindAPI(EGL_OPENGL_ES_API);
    EGLint attrs[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
                      EGL_SURFACE_TYPE, window ? EGL_WINDOW_BIT : EGL_PBUFFER_BIT,
                      EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
                      EGL_ALPHA_SIZE, window ? 0 : 8, EGL_NONE};
    EGLint n = 0;
    EGLConfig cfgs[64];
    if (!eglChooseConfig(dpy, attrs, cfgs, 64, &n) || n == 0) {
        if (window)
            die("eglChooseConfig");
        *cfg_out = NULL;
    } else {
        *cfg_out = cfgs[0];
        if (window) /* KWin wants the config whose native visual is XRGB8888 */
            for (int i = 0; i < n; i++) {
                EGLint id = 0;
                eglGetConfigAttrib(dpy, cfgs[i], EGL_NATIVE_VISUAL_ID, &id);
                if (id == GBM_FORMAT_XRGB8888) {
                    *cfg_out = cfgs[i];
                    break;
                }
            }
    }
}

static EGLContext make_context(EGLConfig cfg)
{
    EGLint ctx_attrs[] = {EGL_CONTEXT_MAJOR_VERSION, 3, EGL_CONTEXT_MINOR_VERSION, 1, EGL_NONE};
    EGLContext ctx = eglCreateContext(dpy, cfg, EGL_NO_CONTEXT, ctx_attrs);
    if (ctx == EGL_NO_CONTEXT)
        die("eglCreateContext");
    return ctx;
}

static void surfaceless(void)
{
    PFNEGLGETPLATFORMDISPLAYEXTPROC gpd =
        (PFNEGLGETPLATFORMDISPLAYEXTPROC)eglGetProcAddress("eglGetPlatformDisplayEXT");
    dpy = gpd(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
    EGLConfig cfg;
    context(&cfg, 0);
    EGLContext ctx = make_context(cfg);
    if (!eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, ctx))
        die("eglMakeCurrent");
    printf("renderer: %s\n", glGetString(GL_RENDERER));
}

static GLuint fbo_rgba(int w, int h, GLuint *tex_out, int depth)
{
    GLuint fb, tex, rb;
    glGenFramebuffers(1, &fb);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexStorage2D(GL_TEXTURE_2D, 1, GL_RGBA8, w, h);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    if (depth) {
        glGenRenderbuffers(1, &rb);
        glBindRenderbuffer(GL_RENDERBUFFER, rb);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, w, h);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_STENCIL_ATTACHMENT, GL_RENDERBUFFER, rb);
    }
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        die("framebuffer");
    if (tex_out)
        *tex_out = tex;
    return fb;
}

static const char *VS =
    "#version 300 es\n"
    "layout(location=0) in vec2 pos; layout(location=1) in vec2 uv;\n"
    "uniform mat4 mvp; out vec2 v;\n"
    "void main(){ v = uv; gl_Position = mvp * vec4(pos, 0.0, 1.0); }\n";
static const char *FS =
    "#version 300 es\nprecision mediump float;\n"
    "in vec2 v; uniform sampler2D tex; uniform float opacity; out vec4 c;\n"
    "void main(){ c = texture(tex, v) * opacity; }\n";

static const float QUAD[] = {-1, -1, 0, 0, 1, -1, 1, 0, -1, 1, 0, 1, 1, 1, 1, 1};
static const float IDENT[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};

static GLuint quad_vao(void)
{
    GLuint vao, vbo;
    glGenVertexArrays(1, &vao);
    glBindVertexArray(vao);
    glGenBuffers(1, &vbo);
    glBindBuffer(GL_ARRAY_BUFFER, vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof QUAD, QUAD, GL_STATIC_DRAW);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 16, (void *)0);
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 16, (void *)8);
    glEnableVertexAttribArray(0);
    glEnableVertexAttribArray(1);
    return vao;
}

static GLuint texture(int w, int h, int mips)
{
    unsigned *px = malloc((size_t)w * h * 4);
    for (int i = 0; i < w * h; i++)
        px[i] = 0xff000000u | (unsigned)(i * 2654435761u >> 8);
    GLuint t;
    glGenTextures(1, &t);
    glBindTexture(GL_TEXTURE_2D, t);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, px);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, mips ? GL_LINEAR_MIPMAP_LINEAR : GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    if (mips)
        glGenerateMipmap(GL_TEXTURE_2D);
    free(px);
    return t;
}

static void phase_clear(void)
{
    GLuint fb = fbo_rgba(256, 256, NULL, 1);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glViewport(0, 0, 256, 256);
    for (int i = 0; i < 8; i++) {
        glClearColor(i / 8.0f, 0.5f, 1.0f - i / 8.0f, 1.0f);
        glClearDepthf(i / 8.0f);
        glClearStencil(i);
        glClear(GL_COLOR_BUFFER_BIT | (i & 1 ? GL_DEPTH_BUFFER_BIT | GL_STENCIL_BUFFER_BIT : 0));
        glFlush();
    }
    glEnable(GL_SCISSOR_TEST);
    glScissor(13, 17, 101, 77);
    glClearColor(0.25f, 0.75f, 0.1f, 0.6f);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    glDisable(GL_SCISSOR_TEST);
    GLfloat c[4] = {1, 0, 0, 1};
    glClearBufferfv(GL_COLOR, 0, c);
    glClearBufferfi(GL_DEPTH_STENCIL, 0, 0.5f, 3);
    glColorMask(GL_TRUE, GL_FALSE, GL_TRUE, GL_FALSE); /* a masked clear: drawn, not fast */
    glClear(GL_COLOR_BUFFER_BIT);
    glColorMask(GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE);
    glFinish();
}

static void phase_draw(void)
{
    GLuint fb = fbo_rgba(512, 512, NULL, 1);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glViewport(0, 0, 512, 512);
    GLuint p = program(VS, FS);
    glUseProgram(p);
    glUniformMatrix4fv(glGetUniformLocation(p, "mvp"), 1, GL_FALSE, IDENT);
    glUniform1f(glGetUniformLocation(p, "opacity"), 0.8f);
    GLuint vao = quad_vao();
    GLuint t1 = texture(64, 64, 1), t2 = texture(300, 200, 0);
    glEnable(GL_BLEND);
    glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    glEnable(GL_DEPTH_TEST);
    for (int i = 0; i < 6; i++) {
        glBindTexture(GL_TEXTURE_2D, i & 1 ? t1 : t2);
        glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    }
    /* indexed + instanced, a UBO, two samplers */
    static const char *VS2 =
        "#version 300 es\nlayout(location=0) in vec2 pos; layout(location=1) in vec2 uv;\n"
        "layout(std140) uniform U { vec4 off[16]; }; out vec2 v;\n"
        "void main(){ v = uv; gl_Position = vec4(pos * 0.1 + off[gl_InstanceID].xy, 0.5, 1.0); }\n";
    static const char *FS2 =
        "#version 300 es\nprecision mediump float; in vec2 v;\n"
        "uniform sampler2D a; uniform sampler2D b; out vec4 c;\n"
        "void main(){ c = mix(texture(a, v), texture(b, v.yx), 0.5); }\n";
    GLuint p2 = program(VS2, FS2);
    glUseProgram(p2);
    float off[64];
    for (int i = 0; i < 16; i++)
        off[i * 4] = (i % 4) * 0.5f - 0.75f, off[i * 4 + 1] = (i / 4) * 0.5f - 0.75f,
                off[i * 4 + 2] = off[i * 4 + 3] = 0;
    GLuint ubo, ibo;
    glGenBuffers(1, &ubo);
    glBindBuffer(GL_UNIFORM_BUFFER, ubo);
    glBufferData(GL_UNIFORM_BUFFER, sizeof off, off, GL_DYNAMIC_DRAW);
    glBindBufferBase(GL_UNIFORM_BUFFER, 0, ubo);
    glUniformBlockBinding(p2, glGetUniformBlockIndex(p2, "U"), 0);
    glUniform1i(glGetUniformLocation(p2, "a"), 0);
    glUniform1i(glGetUniformLocation(p2, "b"), 1);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, t1);
    glActiveTexture(GL_TEXTURE1);
    glBindTexture(GL_TEXTURE_2D, t2);
    static const unsigned short idx[] = {0, 1, 2, 2, 1, 3};
    glGenBuffers(1, &ibo);
    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, ibo);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, sizeof idx, idx, GL_STATIC_DRAW);
    glDrawElementsInstanced(GL_TRIANGLES, 6, GL_UNSIGNED_SHORT, 0, 16);
    /* stencil + a partial texture update between draws */
    glEnable(GL_STENCIL_TEST);
    glStencilFunc(GL_ALWAYS, 1, 0xff);
    glStencilOp(GL_KEEP, GL_KEEP, GL_REPLACE);
    unsigned px[32 * 32];
    memset(px, 0x5a, sizeof px);
    glTexSubImage2D(GL_TEXTURE_2D, 0, 10, 10, 32, 32, GL_RGBA, GL_UNSIGNED_BYTE, px);
    glDrawElementsInstanced(GL_TRIANGLES, 6, GL_UNSIGNED_SHORT, 0, 4);
    glDrawArrays(GL_LINES, 0, 4);
    glDrawArrays(GL_POINTS, 0, 4);
    (void)vao;
    glFinish();
}

static void phase_blit(void)
{
    GLuint ta, tb;
    GLuint a = fbo_rgba(640, 480, &ta, 0), b = fbo_rgba(1024, 768, &tb, 0);
    glBindFramebuffer(GL_FRAMEBUFFER, a);
    glClearColor(0.2f, 0.4f, 0.6f, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glBindFramebuffer(GL_READ_FRAMEBUFFER, a);
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, b);
    glBlitFramebuffer(0, 0, 640, 480, 0, 0, 640, 480, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    glBlitFramebuffer(0, 0, 640, 480, 0, 0, 1024, 768, GL_COLOR_BUFFER_BIT, GL_LINEAR);
    glBlitFramebuffer(0, 0, 640, 480, 0, 768, 1024, 0, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    glBindFramebuffer(GL_FRAMEBUFFER, b);
    GLuint t = texture(256, 256, 0);
    glBindTexture(GL_TEXTURE_2D, t);
    glCopyTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 100, 100, 128, 128);
    unsigned *px = malloc(1024 * 768 * 4);
    glReadPixels(0, 0, 1024, 768, GL_RGBA, GL_UNSIGNED_BYTE, px);
    GLuint pbo[2];
    glGenBuffers(2, pbo);
    glBindBuffer(GL_PIXEL_PACK_BUFFER, pbo[0]);
    glBufferData(GL_PIXEL_PACK_BUFFER, 1024 * 768 * 4, NULL, GL_STREAM_READ);
    glReadPixels(0, 0, 1024, 768, GL_RGBA, GL_UNSIGNED_BYTE, 0);
    void *m = glMapBufferRange(GL_PIXEL_PACK_BUFFER, 0, 4096, GL_MAP_READ_BIT);
    if (m)
        glUnmapBuffer(GL_PIXEL_PACK_BUFFER);
    glBindBuffer(GL_PIXEL_PACK_BUFFER, 0);
    glBindBuffer(GL_PIXEL_UNPACK_BUFFER, pbo[1]);
    glBufferData(GL_PIXEL_UNPACK_BUFFER, 256 * 256 * 4, px, GL_STREAM_DRAW);
    glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 256, GL_RGBA, GL_UNSIGNED_BYTE, 0);
    glBindBuffer(GL_PIXEL_UNPACK_BUFFER, 0);
    glBindBuffer(GL_COPY_READ_BUFFER, pbo[0]);
    glBindBuffer(GL_COPY_WRITE_BUFFER, pbo[1]);
    glCopyBufferSubData(GL_COPY_READ_BUFFER, GL_COPY_WRITE_BUFFER, 64, 128, 65536);
    free(px);
    glFinish();
}

static void phase_query(void)
{
    GLuint fb = fbo_rgba(128, 128, NULL, 1);
    glBindFramebuffer(GL_FRAMEBUFFER, fb);
    glViewport(0, 0, 128, 128);
    GLuint p = program(VS, FS);
    glUseProgram(p);
    glUniformMatrix4fv(glGetUniformLocation(p, "mvp"), 1, GL_FALSE, IDENT);
    glUniform1f(glGetUniformLocation(p, "opacity"), 1);
    quad_vao();
    texture(16, 16, 0);
    GLuint q[2];
    glGenQueries(2, q);
    glBeginQuery(GL_ANY_SAMPLES_PASSED, q[0]);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glEndQuery(GL_ANY_SAMPLES_PASSED);
    GLuint r = 0; /* only availability: the no-op shim never writes the results */
    glGetQueryObjectuiv(q[0], GL_QUERY_RESULT_AVAILABLE, &r);
    glBeginQuery(GL_ANY_SAMPLES_PASSED_CONSERVATIVE, q[1]);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glEndQuery(GL_ANY_SAMPLES_PASSED_CONSERVATIVE);
    GLsync s = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
    glClientWaitSync(s, GL_SYNC_FLUSH_COMMANDS_BIT, 0);
    glDeleteSync(s);
    /* transform feedback */
    static const char *TVS = "#version 300 es\nlayout(location=0) in vec2 pos; out vec4 o;\n"
                             "void main(){ o = vec4(pos, 1.0, 2.0); gl_Position = o; }\n";
    static const char *TFS = "#version 300 es\nprecision mediump float; out vec4 c;\n"
                             "void main(){ c = vec4(1.0); }\n";
    GLuint tp = glCreateProgram();
    glAttachShader(tp, shader(GL_VERTEX_SHADER, TVS));
    glAttachShader(tp, shader(GL_FRAGMENT_SHADER, TFS));
    const char *vary[] = {"o"};
    glTransformFeedbackVaryings(tp, 1, vary, GL_INTERLEAVED_ATTRIBS);
    glLinkProgram(tp);
    glUseProgram(tp);
    GLuint xb;
    glGenBuffers(1, &xb);
    glBindBuffer(GL_TRANSFORM_FEEDBACK_BUFFER, xb);
    glBufferData(GL_TRANSFORM_FEEDBACK_BUFFER, 4096, NULL, GL_STREAM_READ);
    glBindBufferBase(GL_TRANSFORM_FEEDBACK_BUFFER, 0, xb);
    GLuint pq;
    glGenQueries(1, &pq);
    glBeginQuery(GL_TRANSFORM_FEEDBACK_PRIMITIVES_WRITTEN, pq);
    glBeginTransformFeedback(GL_POINTS);
    glDrawArrays(GL_POINTS, 0, 4);
    glEndTransformFeedback();
    glEndQuery(GL_TRANSFORM_FEEDBACK_PRIMITIVES_WRITTEN);
    glGetQueryObjectuiv(pq, GL_QUERY_RESULT_AVAILABLE, &r);
    glFinish();
}

static void phase_compute(void)
{
    static const char *CS =
        "#version 310 es\nlayout(local_size_x=64) in;\n"
        "layout(std430, binding=0) buffer B { uint d[]; };\n"
        "void main(){ d[gl_GlobalInvocationID.x] = gl_GlobalInvocationID.x * 3u; }\n";
    GLuint p = glCreateProgram();
    glAttachShader(p, shader(GL_COMPUTE_SHADER, CS));
    glLinkProgram(p);
    GLint ok = 0;
    glGetProgramiv(p, GL_LINK_STATUS, &ok);
    if (!ok)
        die("compute link");
    glUseProgram(p);
    GLuint b, ib;
    glGenBuffers(1, &b);
    glBindBuffer(GL_SHADER_STORAGE_BUFFER, b);
    glBufferData(GL_SHADER_STORAGE_BUFFER, 64 * 16 * 4, NULL, GL_DYNAMIC_COPY);
    glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, b);
    glDispatchCompute(16, 1, 1);
    glMemoryBarrier(GL_SHADER_STORAGE_BARRIER_BIT);
    static const GLuint ind[3] = {8, 1, 1};
    glGenBuffers(1, &ib);
    glBindBuffer(GL_DISPATCH_INDIRECT_BUFFER, ib);
    glBufferData(GL_DISPATCH_INDIRECT_BUFFER, sizeof ind, ind, GL_STATIC_DRAW);
    glDispatchComputeIndirect(0);
    glFinish();
}

static EGLImageKHR import_bo(struct gbm_bo *bo, PFNEGLCREATEIMAGEKHRPROC create_image)
{
    EGLint ia[] = {EGL_WIDTH, (EGLint)gbm_bo_get_width(bo), EGL_HEIGHT, (EGLint)gbm_bo_get_height(bo),
                   EGL_LINUX_DRM_FOURCC_EXT, (EGLint)gbm_bo_get_format(bo),
                   EGL_DMA_BUF_PLANE0_FD_EXT, gbm_bo_get_fd(bo), EGL_DMA_BUF_PLANE0_OFFSET_EXT, 0,
                   EGL_DMA_BUF_PLANE0_PITCH_EXT, (EGLint)gbm_bo_get_stride(bo), EGL_NONE};
    return create_image(dpy, EGL_NO_CONTEXT, EGL_LINUX_DMA_BUF_EXT, NULL, ia);
}

/* KWin 6's DRM backend: its own swapchain of GBM buffers (EglGbmLayerSurface), each imported
 * as an EGLImage and rendered through an FBO; clients' dma-bufs imported as textures. */
static void phase_kwin(void)
{
    int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        die("open renderD128");
    struct gbm_device *gbm = gbm_create_device(fd);
    if (!gbm)
        die("gbm_create_device");
    PFNEGLGETPLATFORMDISPLAYEXTPROC gpd =
        (PFNEGLGETPLATFORMDISPLAYEXTPROC)eglGetProcAddress("eglGetPlatformDisplayEXT");
    dpy = gpd(EGL_PLATFORM_GBM_KHR, gbm, NULL);
    EGLConfig cfg;
    context(&cfg, 0);
    EGLContext ctx = make_context(EGL_NO_CONFIG_KHR);
    if (!eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, ctx))
        die("eglMakeCurrent");
    printf("renderer: %s\n", glGetString(GL_RENDERER));
    PFNEGLCREATEIMAGEKHRPROC create_image =
        (PFNEGLCREATEIMAGEKHRPROC)eglGetProcAddress("eglCreateImageKHR");
    PFNGLEGLIMAGETARGETTEXTURE2DOESPROC image_target =
        (PFNGLEGLIMAGETARGETTEXTURE2DOESPROC)eglGetProcAddress("glEGLImageTargetTexture2DOES");
    const int W = 1920, H = 1080;
    /* scanout buffers: X-tiled XRGB8888 (SCANOUT itself makes GBM ask for a dumb buffer,
     * which the no-op shim lacks; crocus builds the same batches) */
    GLuint fbs[3];
    for (int i = 0; i < 3; i++) {
        /* KWin asks with the modifiers the plane takes: X-tiled, then linear */
        static const uint64_t mods[] = {0x0100000000000001ull, 0};
        struct gbm_bo *bo = gbm_bo_create_with_modifiers2(
            gbm, W, H, GBM_FORMAT_XRGB8888, mods, 2,
            getenv("CAPTURE_SCANOUT") ? GBM_BO_USE_SCANOUT | GBM_BO_USE_RENDERING
                                      : GBM_BO_USE_RENDERING);
        if (!bo)
            { perror("gbm_bo_create"); die("gbm_bo_create"); }
        if (i == 0)
            printf("scanout bo %ux%u stride %u modifier 0x%llx\n", gbm_bo_get_width(bo),
                   gbm_bo_get_height(bo), gbm_bo_get_stride(bo),
                   (unsigned long long)gbm_bo_get_modifier(bo));
        EGLImageKHR img = import_bo(bo, create_image);
        if (img == EGL_NO_IMAGE_KHR)
            die("import scanout bo");
        GLuint t;
        glGenTextures(1, &t);
        glBindTexture(GL_TEXTURE_2D, t);
        image_target(GL_TEXTURE_2D, img);
        glGenFramebuffers(1, &fbs[i]);
        glBindFramebuffer(GL_FRAMEBUFFER, fbs[i]);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, t, 0);
        if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
            die("scanout framebuffer");
    }
    GLuint p = program(VS, FS);
    glUseProgram(p);
    GLint mvp = glGetUniformLocation(p, "mvp"), op = glGetUniformLocation(p, "opacity");
    quad_vao();
    GLuint wall = texture(1920, 1080, 0), win = texture(800, 600, 0);
    /* a client buffer shared by dma-buf (PRIME), as a Wayland client's would be */
    GLuint client = 0;
    struct gbm_bo *cbo = gbm_bo_create(gbm, 640, 480, GBM_FORMAT_ARGB8888,
                                       GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR);
    if (cbo) {
        EGLImageKHR img = import_bo(cbo, create_image);
        if (img != EGL_NO_IMAGE_KHR) {
            glGenTextures(1, &client);
            glBindTexture(GL_TEXTURE_2D, client);
            image_target(GL_TEXTURE_2D, img);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            printf("dma-buf client texture imported\n");
        } else
            printf("dma-buf import failed 0x%x\n", eglGetError());
    }
    glEnable(GL_BLEND);
    glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    for (int frame = 0; frame < 6; frame++) {
        glBindFramebuffer(GL_FRAMEBUFFER, fbs[frame % 3]);
        glViewport(0, 0, W, H);
        glClearColor(0, 0, 0, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        glUniformMatrix4fv(mvp, 1, GL_FALSE, IDENT);
        glUniform1f(op, 1);
        glBindTexture(GL_TEXTURE_2D, wall);
        glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        for (int w = 0; w < 3; w++) {
            float m[16] = {0.4f, 0, 0, 0, 0, 0.4f, 0, 0, 0, 0, 1, 0,
                           -0.5f + w * 0.4f + frame * 0.01f, 0.2f - w * 0.2f, 0, 1};
            glUniformMatrix4fv(mvp, 1, GL_FALSE, m);
            glUniform1f(op, w == 2 ? 0.7f : 1.0f);
            glBindTexture(GL_TEXTURE_2D, w == 1 && client ? client : win);
            glEnable(GL_SCISSOR_TEST);
            glScissor(100 * w, 50 * w, 900, 700);
            glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
            glDisable(GL_SCISSOR_TEST);
        }
        /* KWin ends a frame with a fence it exports or waits on, then flushes */
        GLsync s = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
        glFlush();
        glDeleteSync(s);
    }
    glFinish();
    (void)cfg;
}

int main(int argc, char **argv)
{
    const char *ph = argc > 1 ? argv[1] : "";
    if (strcmp(ph, "kwin") == 0) {
        phase_kwin();
    } else {
        surfaceless();
        if (strcmp(ph, "clear") == 0)
            phase_clear();
        else if (strcmp(ph, "draw") == 0)
            phase_draw();
        else if (strcmp(ph, "blit") == 0)
            phase_blit();
        else if (strcmp(ph, "query") == 0)
            phase_query();
        else if (strcmp(ph, "compute") == 0)
            phase_compute();
        else
            die("phase: clear|draw|blit|query|compute|kwin");
    }
    printf("crocus_capture %s done\n", ph);
    return 0;
}
