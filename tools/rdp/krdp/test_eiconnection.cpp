// Unit test of Hydra's KRdp libei backport (tools/rdp/krdp): where a point of the RDP video
// lands in a libei device region. Built and run by build-krdp.sh against the built libKRdp.
#include <QCoreApplication>
#include <QPointF>
#include <QRectF>
#include <QSizeF>

#include <cstdio>

#include "EiConnection.h"

static int failures = 0;

static void expect(const char *what, QPointF got, QPointF want)
{
    if (qAbs(got.x() - want.x()) > 1e-9 || qAbs(got.y() - want.y()) > 1e-9) {
        std::printf("FAIL %s: got (%g, %g), want (%g, %g)\n", what, got.x(), got.y(), want.x(), want.y());
        ++failures;
    } else {
        std::printf("ok   %s\n", what);
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    using KRdp::EiConnection;
    const QSizeF stream{1280, 800};

    // same size, region at the origin: unchanged
    expect("identity", EiConnection::mapToRegion({100, 200}, stream, {0, 0, 1280, 800}), {100, 200});
    // a second screen to the right: shifted by its origin
    expect("offset region", EiConnection::mapToRegion({100, 200}, stream, {1920, 0, 1280, 800}), {2020, 200});
    // scaled output (logical 640x400 shown as 1280x800 video)
    expect("scaled", EiConnection::mapToRegion({640, 400}, stream, {0, 0, 640, 400}), {320, 200});
    // outside the video: kept inside the region (its right/bottom edge is outside it)
    expect("clamp low", EiConnection::mapToRegion({-50, -1}, stream, {10, 20, 1280, 800}), {10, 20});
    expect("clamp high", EiConnection::mapToRegion({5000, 900}, stream, {0, 0, 1280, 800}), {1279, 799});
    // unknown video size: the region's corner, never a division by zero
    expect("empty stream", EiConnection::mapToRegion({5, 5}, QSizeF{}, {7, 9, 100, 100}), {7, 9});

    std::printf("%s (%d failures)\n", failures ? "EICONNECTION-TEST FAILED" : "EICONNECTION-TEST OK", failures);
    return failures ? 1 : 0;
}
