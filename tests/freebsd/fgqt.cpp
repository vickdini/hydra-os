// fgqt: a small FreeBSD Qt 6 program for milestone 10 (microkernel wave 13, Group FG).
//
//   fgqt [gl] [seconds]
//
// A window "FreeBSD Qt on Hydra" with a line of text and a square that moves 60 times a
// second. Without "gl" it is a QWidget painted by Qt's raster engine (on Wayland: wl_shm
// buffers from FreeBSD's memfd_create / shm_open2); with "gl" a QOpenGLWindow drawn through
// EGL and Mesa (llvmpipe on wl_shm, or the DRM path). It prints, for the test logs:
//   FGQT-START <platform> <mode>, FGQT-SHOWN, KEY <text> <code>, CLICK <x> <y>,
//   RESIZE <w> <h>, every 5 s FGQT-FPS frames=<n> fps=<f> paint_ms=<avg ms per frame> cpu_ms=<process CPU ms>,
//   FGQT-GL <vendor> | <renderer> | <version> (gl mode), FGQT-CLOSED at the end.
// Escape or closing the window ends it; so does the optional time limit.
// Build: tools/personality/build-fbsdfg.sh (clang-15, FreeBSD sysroot + qt6-base's headers;
// no moc: no Q_OBJECT, only virtual overrides and lambdas).
#include <QtGui/QGuiApplication>
#include <QtGui/QKeyEvent>
#include <QtGui/QOpenGLFunctions>
#include <QtGui/QPainter>
#include <QtOpenGL/QOpenGLWindow>
#include <QtCore/QElapsedTimer>
#include <QtCore/QPointer>
#include <QtCore/QTimer>
#include <QtWidgets/QApplication>
#include <QtWidgets/QWidget>
#include <cstdio>
#include <cstring>
#include <sys/resource.h>

static long cpu_ms()
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000L + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000L;
}

// Frame counting shared by both modes
struct Meter {
    QElapsedTimer since;
    long frames = 0, total = 0;
    qint64 paint_ns = 0;
    long cpu0 = 0;
    void start()
    {
        since.start();
        cpu0 = cpu_ms();
    }
    void frame(qint64 ns)
    {
        frames++;
        total++;
        paint_ns += ns;
        if (since.elapsed() >= 5000) {
            double s = since.elapsed() / 1000.0;
            long c = cpu_ms();
            printf("FGQT-FPS frames=%ld fps=%.1f paint_ms=%.2f cpu_ms=%ld\n", frames, frames / s, frames ? paint_ns / 1e6 / frames : 0.0, c - cpu0);
            fflush(stdout);
            frames = 0;
            paint_ns = 0;
            cpu0 = c;
            since.restart();
        }
    }
};

static void on_key(QKeyEvent *e, QWindow *w)
{
    printf("KEY %s %d\n", e->text().toUtf8().constData(), e->key());
    fflush(stdout);
    if (e->key() == Qt::Key_Escape && w)
        w->close();
}

class Square : public QWidget {
public:
    Meter m;
    int t = 0;
    Square()
    {
        setWindowTitle("FreeBSD Qt on Hydra");
        resize(640, 400);
        m.start();
    }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QElapsedTimer pt;
        pt.start();
        QPainter p(this);
        p.fillRect(rect(), QColor(30, 60, 110));
        p.setPen(Qt::white);
        QFont f = p.font();
        f.setPointSize(18);
        p.setFont(f);
        p.drawText(20, 40, "FreeBSD Qt 6 program on Hydra (raster, wl_shm)");
        int x = 20 + (t * 4) % qMax(1, width() - 120);
        p.fillRect(x, height() / 2 - 40, 80, 80, QColor(240, 160, 40));
        p.end();
        m.frame(pt.nsecsElapsed());
    }
    void keyPressEvent(QKeyEvent *e) override
    {
        on_key(e, nullptr);
        if (e->key() == Qt::Key_Escape)
            close();
    }
    void mousePressEvent(QMouseEvent *e) override
    {
        printf("CLICK %d %d\n", (int)e->position().x(), (int)e->position().y());
        fflush(stdout);
    }
    void resizeEvent(QResizeEvent *) override
    {
        printf("RESIZE %d %d\n", width(), height());
        fflush(stdout);
    }
    void showEvent(QShowEvent *) override
    {
        printf("FGQT-SHOWN\n");
        fflush(stdout);
    }
};

class GlSquare : public QOpenGLWindow, protected QOpenGLFunctions {
public:
    Meter m;
    int t = 0;
    GlSquare()
    {
        setTitle("FreeBSD Qt on Hydra (OpenGL)");
        resize(640, 400);
        m.start();
    }

protected:
    void initializeGL() override
    {
        initializeOpenGLFunctions();
        printf("FGQT-GL %s | %s | %s\n", (const char *)glGetString(GL_VENDOR), (const char *)glGetString(GL_RENDERER), (const char *)glGetString(GL_VERSION));
        fflush(stdout);
    }
    void paintGL() override
    {
        QElapsedTimer pt;
        pt.start();
        int w = width() * devicePixelRatio(), h = height() * devicePixelRatio();
        glDisable(GL_SCISSOR_TEST);
        glClearColor(0.1f, 0.25f, 0.45f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glEnable(GL_SCISSOR_TEST);
        int x = 20 + (t * 4) % qMax(1, w - 120);
        glScissor(x, h / 2 - 40, 80, 80);
        glClearColor(0.95f, 0.6f, 0.15f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glFinish();
        m.frame(pt.nsecsElapsed());
    }
    void keyPressEvent(QKeyEvent *e) override { on_key(e, this); }
    void mousePressEvent(QMouseEvent *e) override
    {
        printf("CLICK %d %d\n", (int)e->position().x(), (int)e->position().y());
        fflush(stdout);
    }
    void resizeGL(int w, int h) override
    {
        printf("RESIZE %d %d\n", w, h);
        fflush(stdout);
    }
    void exposeEvent(QExposeEvent *e) override
    {
        static bool once;
        if (!once && isExposed()) {
            once = true;
            printf("FGQT-SHOWN\n");
            fflush(stdout);
        }
        QOpenGLWindow::exposeEvent(e);
    }
};

int main(int argc, char **argv)
{
    bool gl = argc > 1 && strcmp(argv[1], "gl") == 0;
    int secs = 0;
    for (int i = 1; i < argc; i++)
        if (argv[i][0] >= '0' && argv[i][0] <= '9')
            secs = atoi(argv[i]);
    setvbuf(stdout, nullptr, _IOLBF, 0);
    QApplication app(argc, argv);
    app.setDesktopFileName("fgqt");
    printf("FGQT-START %s %s\n", QGuiApplication::platformName().toUtf8().constData(), gl ? "gl" : "raster");
    fflush(stdout);
    QTimer tick;
    if (gl) {
        auto *w = new GlSquare;
        w->show();
        QObject::connect(&tick, &QTimer::timeout, [w] { w->t++; w->update(); });
    } else {
        QPointer<Square> w = new Square;
        w->setAttribute(Qt::WA_DeleteOnClose);
        w->show();
        QObject::connect(&tick, &QTimer::timeout, [w] {
            if (w) {
                w->t++;
                w->update();
            }
        });
    }
    tick.start(16);
    if (secs)
        QTimer::singleShot(secs * 1000, &app, [] { QCoreApplication::quit(); });
    int r = app.exec();
    printf("FGQT-CLOSED %d\n", r);
    return r;
}
