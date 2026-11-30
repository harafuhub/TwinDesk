// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// The other phone's internet (PeerNetVpn, PeerTunVpn) as foreground services, so Android doesn't
// stop them in the background while the switch still shows on. Started with
// startForegroundService from the front (the switch, or the VPN consent's activity), they call
// startForeground at once, before anything else.
// The type: systemExempted, the one Android 14+ gives VPN apps (FOREGROUND_SERVICE_SYSTEM_EXEMPTED,
// allowed once the VPN consent is given: the ACTIVATE_VPN app-op); should Android refuse it,
// connectedDevice (the other phone is one, as TwinService), then an ordinary notification.
package com.twindesk.android

import android.app.Notification
import android.app.Service
import android.content.pm.ServiceInfo
import android.os.Build
import android.util.Log

object VpnForeground {
    fun start(s: Service, id: Int, n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            for (type in intArrayOf(ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)) {
                try { s.startForeground(id, n, type); return } catch (e: Exception) { Log.w("TwinDesk", "vpn foreground ($type): $e") }
            }
        } else {
            try { s.startForeground(id, n); return } catch (e: Exception) { Log.w("TwinDesk", "vpn foreground: $e") }
        }
        runCatching { Notify.nm(s).notify(id, n) }
    }

    fun stop(s: Service) {
        runCatching { s.stopForeground(Service.STOP_FOREGROUND_REMOVE) }
    }
}
