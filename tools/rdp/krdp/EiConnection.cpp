// SPDX-FileCopyrightText: 2026 David Edmundson <davidedmundson@kde.org>
// SPDX-FileCopyrightText: 2026 Hydra OS (backport to KRdp 6.6 and libei 1.5)
//
// SPDX-License-Identifier: LGPL-2.1-only OR LGPL-3.0-only OR LicenseRef-KDE-Accepted-LGPL

#include "EiConnection.h"

#include <QHash>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QScopeGuard>
#include <QSocketNotifier>
#include <QWheelEvent>

#include <libei.h>
#include <linux/input.h>

#include "krdp_logging.h"

namespace KRdp
{

// One device the compositor gave us (libei 1.5: the EIS server decides which devices exist;
// KWin offers a keyboard and an absolute pointer with buttons and scrolling)
class EiDevice
{
public:
    explicit EiDevice(struct ei_device *device)
        : m_device(ei_device_ref(device))
    {
        for (size_t i = 0; auto eiRegion = ei_device_get_region(device, i); ++i) {
            const QRectF rect{static_cast<qreal>(ei_region_get_x(eiRegion)),
                              static_cast<qreal>(ei_region_get_y(eiRegion)),
                              static_cast<qreal>(ei_region_get_width(eiRegion)),
                              static_cast<qreal>(ei_region_get_height(eiRegion))};
            m_regions.push_back(rect);
            if (const auto mappingId = ei_region_get_mapping_id(eiRegion)) {
                m_mappedRegions.insert(QString::fromUtf8(mappingId), rect);
            }
        }
    }

    ~EiDevice()
    {
        ei_device_unref(m_device);
    }

    EiDevice(const EiDevice &) = delete;
    EiDevice &operator=(const EiDevice &) = delete;

    struct ei_device *device() const
    {
        return m_device;
    }

    std::optional<QRectF> regionForMapping(const QString &mappingId) const
    {
        const auto it = m_mappedRegions.constFind(mappingId);
        if (it != m_mappedRegions.cend()) {
            return *it;
        }
        return std::nullopt;
    }

    const std::vector<QRectF> &regions() const
    {
        return m_regions;
    }

    bool emulating = false;

private:
    struct ei_device *m_device = nullptr;
    std::vector<QRectF> m_regions;
    QHash<QString, QRectF> m_mappedRegions;
};

EiConnection::EiConnection(int fd, QObject *parent)
    : QObject(parent)
{
    m_ei = ei_new_sender(this);
    if (!m_ei) {
        qCWarning(KRDP) << "Could not create libei sender context";
        return;
    }

    ei_configure_name(m_ei, "krdp");
    if (const auto rc = ei_setup_backend_fd(m_ei, fd); rc != 0) {
        qCWarning(KRDP) << "Could not set up libei backend:" << rc;
        m_ei = ei_unref(m_ei);
        return;
    }

    m_eisNotifier = std::make_unique<QSocketNotifier>(ei_get_fd(m_ei), QSocketNotifier::Read);
    connect(m_eisNotifier.get(), &QSocketNotifier::activated, this, &EiConnection::onEisReadyRead);
    qCDebug(KRDP) << "Input goes through libei";
}

EiConnection::~EiConnection()
{
    if (!m_ei) {
        return;
    }

    // Keys and buttons still down when the client goes would stay down in the desktop
    releasePressedKeys();

    m_devices.clear();
    ei_disconnect(m_ei);
    while (auto event = ei_get_event(m_ei)) {
        ei_event_unref(event);
    }
    m_ei = ei_unref(m_ei);
}

bool EiConnection::isValid() const
{
    return m_ei;
}

EiDevice *EiConnection::findDevice(int capability) const
{
    for (const auto &device : m_devices) {
        if (device->emulating && ei_device_has_capability(device->device(), static_cast<enum ei_device_capability>(capability))) {
            return device.get();
        }
    }
    return nullptr;
}

EiDevice *EiConnection::findDeviceForMapping(const QString &mappingId, QRectF *region) const
{
    for (const auto &device : m_devices) {
        if (!device->emulating || !ei_device_has_capability(device->device(), EI_DEVICE_CAP_POINTER_ABSOLUTE)) {
            continue;
        }
        if (const auto r = device->regionForMapping(mappingId)) {
            *region = *r;
            return device.get();
        }
    }
    return nullptr;
}

QPointF EiConnection::mapToRegion(const QPointF &streamPosition, const QSizeF &streamSize, const QRectF &region)
{
    if (streamSize.isEmpty()) {
        return region.topLeft();
    }
    const qreal x = std::clamp(streamPosition.x() / streamSize.width(), 0.0, 1.0) * region.width();
    const qreal y = std::clamp(streamPosition.y() / streamSize.height(), 0.0, 1.0) * region.height();
    // (the region's right and bottom edges are outside it)
    return QPointF{region.x() + std::min(x, std::max(region.width() - 1.0, 0.0)), region.y() + std::min(y, std::max(region.height() - 1.0, 0.0))};
}

bool EiConnection::sendEvent(const std::shared_ptr<QEvent> &event, const QSize &streamSize, const QSizeF &logicalSize, const QString &mappingId)
{
    if (!m_ei) {
        return false;
    }

    switch (event->type()) {
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonRelease: {
        auto me = std::static_pointer_cast<QMouseEvent>(event);
        int button = 0;
        if (me->button() == Qt::LeftButton) {
            button = BTN_LEFT;
        } else if (me->button() == Qt::MiddleButton) {
            button = BTN_MIDDLE;
        } else if (me->button() == Qt::RightButton) {
            button = BTN_RIGHT;
        } else if (me->button() == Qt::BackButton) {
            button = BTN_SIDE;
        } else if (me->button() == Qt::ForwardButton) {
            button = BTN_EXTRA;
        } else {
            qCWarning(KRDP) << "Unsupported mouse button" << me->button();
            return true;
        }
        auto device = findDevice(EI_DEVICE_CAP_BUTTON);
        if (!device) {
            qCWarning(KRDP) << "Mouse button event but no button device yet";
            return true;
        }
        const bool press = me->type() == QEvent::MouseButtonPress;
        if (press) {
            m_pressedButtons.insert(button);
        } else if (!m_pressedButtons.erase(button)) {
            return true; // (a release without its press: the compositor would complain)
        }
        ei_device_button_button(device->device(), button, press);
        ei_device_frame(device->device(), ei_now(m_ei));
        return true;
    }
    case QEvent::MouseMove: {
        auto me = std::static_pointer_cast<QMouseEvent>(event);
        const QSizeF stream = streamSize.isEmpty() ? logicalSize : QSizeF(streamSize);
        QRectF region;
        EiDevice *device = mappingId.isEmpty() ? nullptr : findDeviceForMapping(mappingId, &region);
        if (!device) {
            device = findDevice(EI_DEVICE_CAP_POINTER_ABSOLUTE);
            if (!device) {
                return true;
            }
            // Without a mapping: the device's only region, or else the shared output's
            // logical size from the origin
            if (device->regions().size() == 1) {
                region = device->regions().front();
            } else {
                region = QRectF{QPointF{0, 0}, logicalSize.isEmpty() ? stream : logicalSize};
            }
        }
        const QPointF p = mapToRegion(me->position(), stream, region);
        ei_device_pointer_motion_absolute(device->device(), p.x(), p.y());
        ei_device_frame(device->device(), ei_now(m_ei));
        return true;
    }
    case QEvent::Wheel: {
        auto device = findDevice(EI_DEVICE_CAP_SCROLL);
        if (!device) {
            return true;
        }
        // angleDelta holds RDP's wheel units, 120 a notch, as libei's discrete scrolling
        // (negative = up/left)
        auto we = std::static_pointer_cast<QWheelEvent>(event);
        const auto delta = we->angleDelta();
        ei_device_scroll_discrete(device->device(), delta.x(), delta.y());
        ei_device_frame(device->device(), ei_now(m_ei));
        return true;
    }
    case QEvent::KeyPress:
    case QEvent::KeyRelease: {
        auto ke = std::static_pointer_cast<QKeyEvent>(event);
        const int keycode = ke->nativeScanCode();
        if (!keycode) {
            return false; // a Unicode key: no keyboard key for it in libei 1.5
        }
        auto device = findDevice(EI_DEVICE_CAP_KEYBOARD);
        if (!device) {
            qCWarning(KRDP) << "Key event but no keyboard device yet";
            return true;
        }
        const bool press = event->type() == QEvent::KeyPress;
        if (press) {
            m_pressedKeys.insert(keycode);
        } else if (!m_pressedKeys.erase(keycode)) {
            return true;
        }
        ei_device_keyboard_key(device->device(), keycode, press);
        ei_device_frame(device->device(), ei_now(m_ei));
        return true;
    }
    default:
        return true;
    }
}

void EiConnection::releasePressedKeys()
{
    if (auto keyboard = findDevice(EI_DEVICE_CAP_KEYBOARD)) {
        for (int key : m_pressedKeys) {
            ei_device_keyboard_key(keyboard->device(), key, false);
        }
        if (!m_pressedKeys.empty()) {
            ei_device_frame(keyboard->device(), ei_now(m_ei));
        }
    }
    if (auto pointer = findDevice(EI_DEVICE_CAP_BUTTON)) {
        for (int button : m_pressedButtons) {
            ei_device_button_button(pointer->device(), button, false);
        }
        if (!m_pressedButtons.empty()) {
            ei_device_frame(pointer->device(), ei_now(m_ei));
        }
    }
    m_pressedKeys.clear();
    m_pressedButtons.clear();
    for (const auto &device : m_devices) {
        if (device->emulating) {
            ei_device_stop_emulating(device->device());
            device->emulating = false;
        }
    }
}

void EiConnection::processEisEvents()
{
    while (auto event = ei_get_event(m_ei)) {
        auto cleanup = qScopeGuard([event] {
            ei_event_unref(event);
        });

        auto device = ei_event_get_device(event);

        switch (ei_event_get_type(event)) {
        case EI_EVENT_CONNECT:
            qCDebug(KRDP) << "libei connected";
            break;
        case EI_EVENT_DISCONNECT:
            qCWarning(KRDP) << "Portal EIS connection disconnected";
            Q_EMIT error();
            break;
        case EI_EVENT_SEAT_ADDED:
            ei_seat_bind_capabilities(ei_event_get_seat(event),
                                      EI_DEVICE_CAP_POINTER_ABSOLUTE,
                                      EI_DEVICE_CAP_BUTTON,
                                      EI_DEVICE_CAP_SCROLL,
                                      EI_DEVICE_CAP_KEYBOARD,
                                      nullptr);
            break;
        case EI_EVENT_DEVICE_ADDED:
            m_devices.push_back(std::make_unique<EiDevice>(device));
            qCDebug(KRDP) << "libei device" << ei_device_get_name(device) << "regions" << m_devices.back()->regions().size();
            break;
        case EI_EVENT_DEVICE_REMOVED:
            std::erase_if(m_devices, [device](const auto &d) {
                return d->device() == device;
            });
            break;
        case EI_EVENT_DEVICE_RESUMED:
            for (const auto &d : m_devices) {
                if (d->device() == device && !d->emulating) {
                    ei_device_start_emulating(device, ++m_sequence);
                    d->emulating = true;
                }
            }
            break;
        case EI_EVENT_DEVICE_PAUSED:
            for (const auto &d : m_devices) {
                if (d->device() == device) {
                    d->emulating = false;
                }
            }
            break;
        default:
            break;
        }
    }
}

void EiConnection::onEisReadyRead()
{
    if (!m_ei) {
        return;
    }

    ei_dispatch(m_ei);
    processEisEvents();
}

}

#include "moc_EiConnection.cpp"
