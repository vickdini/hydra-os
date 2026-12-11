// Hydra's splash after login: the same picture as Hydra's boot screen (src/video/splash.rs),
// so boot, login screen and desktop follow on without a change of style.
// - Black; the boot logo (images/hydra-logo.png, made from src/video/hydra_logo.bin), its
//   height min(38 % of the screen height, 60 % of the width × 512/535), centred at 42 %.
// - The ring: 5 dots (radius height/230) on a circle (radius height/36) centred at 78 % of
//   the height, as the boot screen's Spinner: one turn every 1.9 s, each dot 90 ms behind
//   the one before, speed 1 - 0.8·cos(2π·t) (fast at the bottom, slow at the top).
// ksplashqml sets `stage` as the session starts and closes the splash itself at the end.
import QtQuick

Rectangle {
    id: root
    color: "black"

    property int stage

    Image {
        id: logo
        source: "images/hydra-logo.png"
        smooth: true
        height: Math.max(16, Math.min(root.height * 0.38, root.width * 0.60 * 512 / 535))
        width: height * 535 / 512
        x: (root.width - width) / 2
        y: root.height * 0.42 - height / 2
    }

    Item {
        id: ring
        readonly property real radius: Math.max(root.height / 36, 10)
        readonly property real dot: Math.max(root.height / 230, 2)
        readonly property real cy: Math.min(root.height * 0.78, root.height - radius - 8)
        // Ticks of the boot screen's timer (100 a second)
        property real t: 0
        x: root.width / 2
        y: cy

        Repeater {
            model: 5
            Rectangle {
                // As Spinner::draw: u = (t + 4·CYCLE - i·DELAY) mod CYCLE, CYCLE 190, DELAY 9
                readonly property real frac: ((ring.t + 760 - index * 9) % 190) / 190
                readonly property real turn: frac - Math.sin(2 * Math.PI * frac) * 130 / 1024
                width: ring.dot * 2
                height: width
                radius: width / 2
                color: Qt.rgba(215 / 255, 250 / 255, 240 / 255, 1)
                x: Math.sin(2 * Math.PI * turn) * ring.radius - width / 2
                y: -Math.cos(2 * Math.PI * turn) * ring.radius - height / 2
            }
        }

        Timer {
            property real start: 0
            interval: 16
            running: true
            repeat: true
            onTriggered: {
                var now = Date.now();
                if (start === 0)
                    start = now;
                ring.t = ((now - start) / 10) % 190;
            }
        }
    }
}
