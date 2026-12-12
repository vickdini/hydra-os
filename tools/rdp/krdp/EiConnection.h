// SPDX-FileCopyrightText: 2026 David Edmundson <davidedmundson@kde.org>
// SPDX-FileCopyrightText: 2026 Hydra OS (backport to KRdp 6.6 and libei 1.5)
//
// SPDX-License-Identifier: LGPL-2.1-only OR LGPL-3.0-only OR LicenseRef-KDE-Accepted-LGPL
//
// Input to the desktop through libei (the portal's ConnectToEIS), backported from KRdp 6.8
// (commit 28d5ddb3 "Port to libei for input"). The portal's NotifyKeyboardKeycode calls,
// which KRdp 6.6 uses, can arrive out of order: xdg-desktop-portal handles each call in a
// thread of its own. With libei all events travel in order over one socket.

#pragma once

#include <memory>
#include <set>
#include <vector>

#include <QObject>
#include <QPointF>
#include <QRectF>
#include <QSizeF>

#include "krdp_export.h"

class QEvent;
class QSize;
class QString;
class QSocketNotifier;
struct ei;
struct ei_device;

namespace KRdp
{

class EiDevice;

class KRDP_EXPORT EiConnection : public QObject
{
    Q_OBJECT

public:
    explicit EiConnection(int fd, QObject *parent = nullptr);
    ~EiConnection() override;

    [[nodiscard]] bool isValid() const;
    /**
     * Sends a mouse, wheel or key event. Returns false when the event could not go through
     * libei (a key without a scan code: the caller sends it another way).
     * @p streamSize the size of the video the client sees, @p logicalSize the size of the
     * shared output in the compositor's coordinates, @p mappingId the stream's mapping_id
     */
    bool sendEvent(const std::shared_ptr<QEvent> &event, const QSize &streamSize, const QSizeF &logicalSize, const QString &mappingId);

    /// Where a point of the stream lands in a device region (exposed for tests)
    static QPointF mapToRegion(const QPointF &streamPosition, const QSizeF &streamSize, const QRectF &region);

Q_SIGNALS:
    void error();

private:
    void processEisEvents();
    void onEisReadyRead();
    EiDevice *findDevice(int capability) const;
    EiDevice *findDeviceForMapping(const QString &mappingId, QRectF *region) const;
    void releasePressedKeys();
    void forgetPressed(struct ei_device *device);

    std::unique_ptr<QSocketNotifier> m_eisNotifier;
    struct ei *m_ei = nullptr;
    std::vector<std::unique_ptr<EiDevice>> m_devices;
    std::set<int> m_pressedKeys;
    std::set<int> m_pressedButtons;
    uint32_t m_sequence = 0;
    bool m_disconnected = false;
};

}
