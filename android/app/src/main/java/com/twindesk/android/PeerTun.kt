// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// The other phone's internet for every app on this one (Connect with Android, Peer.kt): the "All
// apps (full tunnel)" choice next to PeerNet.kt's proxy. A WireGuard client here, the other phone's
// PhoneTun.kt endpoint there (the one a computer uses too), so every app's TCP and UDP leaves
// through the other phone's mobile data or Wi-Fi and through a VPN running there.
//   - Only when both phones can (peer.info's caps: "tun", a build with the relaywg library; the
//     client is native/relaywg/tdclient_linux.go in that same library, so one Go runtime).
//   - Switched on here: a fresh key pair; the public key goes over the TLS session only
//     (phonetun {on: true, key}); the other phone adds this phone as a peer (10.13.37.3/32) and
//     answers phonetun.state {state, port, key, addrs, vpn, address, dns, mtu}.
//   - The VPN (PeerTunVpn): that address, the IPv4 default route, DNS 10.13.37.1 (the other end,
//     answering from the other phone's resolver), its MTU. TwinDesk itself stays outside
//     (addDisallowedApplication), so the session and the tunnel's own UDP to the other phone keep
//     this phone's networks and nothing loops. IPv6 is blocked (no IPv6 address or route: Android
//     blocks the family for the apps in the VPN), so nothing leaks around the tunnel, as Relay's
//     client does on Windows; apps fall back to IPv4.
//   - On once the first handshake is there; received and sent bytes in the card.
//   - Off here (the switch, Stop in the notification), the session ended, or the VPN taken back:
//     the client stops, its keys go, and phonetun {on: false}.
package com.twindesk.android

import android.app.Activity
import android.app.Notification
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

class PeerTun(private val core: Core, private val peer: Peer) {
    @Volatile var on = false; private set // switched on here, for this session
    @Volatile var theirs = PeerTunConfig.Theirs(); private set
    @Volatile private var vpnUp = false
    @Volatile private var asking = false
    @Volatile private var error = ""
    @Volatile private var keys: com.wireguard.crypto.KeyPair? = null
    @Volatile private var started: PeerTunConfig.Client? = null // what the VPN runs
    @Volatile var rx = 0L; private set // bytes in through the tunnel
    @Volatile var tx = 0L; private set // … and out
    @Volatile private var handshake = 0L
    private var ticker: ScheduledFuture<*>? = null

    // This build can be the client (the relaywg library is in it).
    val available: Boolean get() = RelayWg.available

    // off | ask (the VPN permission) | starting | on | error
    val state: String get() = when {
        !on -> if (error.isNotEmpty()) "error" else "off"
        error.isNotEmpty() || theirs.state == "error" -> "error"
        asking -> "ask"
        vpnUp && handshake > 0 -> "on"
        else -> "starting"
    }
    val why: String get() = error.ifEmpty { if (theirs.state == "error") theirs.why else "" }

    // The switch (Peer.setNetOn).
    fun set(v: Boolean) {
        if (!v) return userStop()
        if (on || !peer.connected || !peer.can("tun")) return
        if (!available) { error = tr("This build can’t make a tunnel"); core.changed(); return }
        error = ""
        theirs = PeerTunConfig.Theirs()
        val k = try { com.wireguard.crypto.KeyPair() } catch (e: Throwable) { error = e.message ?: tr("unknown"); core.changed(); return }
        keys = k
        on = true
        peer.send(msg(Proto.T.PHONETUN, "on" to true, "key" to k.publicKey.toBase64()))
        Log.i("TwinDesk", "peertun: asked ${peer.peerName} for a full tunnel")
        val ctx = core.ctx
        if (VpnService.prepare(ctx) == null) launch()
        else {
            asking = true
            runCatching { ctx.startActivity(Intent(ctx, PeerTunActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                .onFailure { userStop(tr("Android didn’t let TwinDesk ask for the VPN permission")) }
        }
        tick()
        core.changed()
    }

    // The VPN permission is there: the VPN as soon as the other phone's endpoint is.
    fun launch() {
        asking = false
        apply()
        core.changed()
    }

    // Off here: the switch, Stop, the permission refused, the VPN taken back (why).
    fun userStop(why: String = "") {
        val was = on
        stop()
        error = why
        if (was && peer.connected) peer.send(msg(Proto.T.PHONETUN, "on" to false))
        core.changed()
    }

    // From Peer.kt: the session ended (nothing to tell the other phone).
    fun ended() {
        if (!on && error.isEmpty()) return
        stop()
        error = ""
        core.changed()
    }

    // From Peer.kt: the other phone's phonetun.state.
    fun onState(m: JSONObject) {
        val a = m.optJSONArray("addrs")
        val addrs = (0 until (a?.length() ?: 0)).map { a!!.optString(it) }.filter { PeerTunConfig.isIpv4(it) }.take(8)
        theirs = PeerTunConfig.Theirs(
            state = m.str("state", 10).takeIf { it in setOf("off", "starting", "on", "error") } ?: "off",
            why = m.str("why", 200), port = m.optInt("port").takeIf { it in 1..65535 } ?: 0,
            key = m.str("key", 64), addrs = addrs, vpn = m.optBoolean("vpn"),
            address = m.str("address", 20), dns = m.str("dns", 20), mtu = m.optInt("mtu"),
        )
        if (on) apply()
        core.changed()
    }

    // The client's settings once the other phone's endpoint is on, else null.
    fun config(): PeerTunConfig.Client? {
        val k = keys ?: return null
        return PeerTunConfig.client(k.privateKey.toHex(), theirs, peer.peerAddress())
    }

    // From PeerTunVpn: up, or down (why).
    fun vpnState(up: Boolean, why: String = "") {
        if (up) { vpnUp = true; notifyOn(); core.changed(); return }
        if (on) userStop(why)
    }

    // (Re)starts the VPN when what it should run changed: the other phone's endpoint came up, or
    // came back with another key or port.
    private fun apply() {
        if (!on || asking) return
        val c = config() ?: return
        if (c == started) return
        started = c
        handshake = 0
        runCatching { core.ctx.startService(Intent(core.ctx, PeerTunVpn::class.java)) }
            .onFailure { userStop(it.message ?: tr("Couldn’t start the VPN")) }
    }

    private fun stop() {
        on = false
        asking = false
        vpnUp = false
        keys = null
        started = null
        theirs = PeerTunConfig.Theirs()
        rx = 0; tx = 0; handshake = 0
        ticker?.cancel(false)
        ticker = null
        PeerTunVpn.stop(core.ctx)
        Notify.nm(core.ctx).cancel(Notify.ID_PEERTUN)
    }

    // The tunnel's counters every 2 s while on (a redraw only when they changed).
    private fun tick() {
        ticker?.cancel(false)
        ticker = core.bg.scheduleWithFixedDelay({
            if (!on || !vpnUp) return@scheduleWithFixedDelay
            val s = RelayWg.get()?.clientStats() ?: return@scheduleWithFixedDelay
            if (s[0] == rx && s[1] == tx && s[2] == handshake) return@scheduleWithFixedDelay
            val first = handshake == 0L && s[2] > 0
            rx = s[0]; tx = s[1]; handshake = s[2]
            if (first) Log.i("TwinDesk", "peertun: handshake with ${peer.peerName}")
            core.changed()
        }, 1, 2, TimeUnit.SECONDS)
    }

    private fun notifyOn() {
        val ctx = core.ctx
        val name = peer.peerName.ifEmpty { tr("the other phone") }
        runCatching {
            Notify.nm(ctx).notify(Notify.ID_PEERTUN, Notification.Builder(ctx, Notify.CH_LINK)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle(tr("Using {name}’s internet", "name" to name))
                .setContentText(tr("All apps connect through {name}.", "name" to name))
                .setContentIntent(Notify.openApp(ctx))
                .setOngoing(true)
                .addAction(Notification.Action.Builder(null, tr("Stop"), Notify.action(ctx, ActionReceiver.PEERTUN_STOP, 25)).build())
                .build())
        }
    }
}

// What the client's settings are, without Android (PeerTunTest).
object PeerTunConfig {
    // The other phone's endpoint, as its phonetun.state says.
    data class Theirs(
        val state: String = "off", val why: String = "", val port: Int = 0, val key: String = "",
        val addrs: List<String> = emptyList(), val vpn: Boolean = false,
        val address: String = "", val dns: String = "", val mtu: Int = 0,
    )

    // What PeerTunVpn sets up: its address, DNS, MTU and the client's IPC.
    data class Client(val address: String, val prefix: Int, val dns: String, val mtu: Int, val endpoint: String, val ipc: String)

    private val IPV4 = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")
    fun isIpv4(s: String) = IPV4.matches(s)

    // Where the other phone is: the session's own address first, then the addresses it gave.
    fun endpointHost(session: String?, addrs: List<String>): String? {
        val a = (session ?: "").removePrefix("::ffff:")
        if (isIpv4(a) && !a.startsWith("127.")) return a
        return addrs.firstOrNull { isIpv4(it) && !it.startsWith("127.") }
    }

    // "10.13.37.3/32" → address and prefix; null for anything else (IPv4 only).
    fun address(s: String): Pair<String, Int>? {
        val parts = s.split('/')
        if (parts.size != 2 || !isIpv4(parts[0])) return null
        val p = parts[1].toIntOrNull()?.takeIf { it in 8..32 } ?: return null
        return parts[0] to p
    }

    // wireguard-go's IPC for the client: the one peer (the other phone), every IPv4 address through it.
    fun clientIpc(privateHex: String, serverHex: String, endpoint: String): String =
        "private_key=$privateHex\nreplace_peers=true\npublic_key=$serverHex\nendpoint=$endpoint\n" +
            "persistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\n"

    // Null until the other phone's endpoint is on and said where it is.
    fun client(privateHex: String, t: Theirs, session: String?): Client? {
        if (t.state != "on" || t.port !in 1..65535) return null
        val serverHex = runCatching { PhoneTunConfig.toHex(PhoneTunConfig.pcKey(true, t.key) ?: return null) }.getOrNull() ?: return null
        val host = endpointHost(session, t.addrs) ?: return null
        val (addr, prefix) = address(t.address) ?: address(PhoneTunConfig.PEER_ADDRESS)!!
        val dns = t.dns.takeIf { isIpv4(it) } ?: PhoneTunConfig.SERVER_ADDRESS
        val mtu = t.mtu.takeIf { it in 1280..1500 } ?: PhoneTunConfig.MTU
        val ep = "$host:${t.port}"
        return Client(addr, prefix, dns, mtu, ep, clientIpc(privateHex, serverHex, ep))
    }
}

// Android's VPN permission, asked from the front.
class PeerTunActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val tun = Core.get(this).peer.tun
        if (!tun.on) { finish(); return }
        val ask = VpnService.prepare(this)
        if (ask == null) { tun.launch(); finish(); return }
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(ask, 1) }.onFailure {
            tun.userStop(tr("Android didn’t let TwinDesk ask for the VPN permission"))
            finish()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        val tun = Core.get(this).peer.tun
        if (resultCode == RESULT_OK) tun.launch()
        else tun.userStop(tr("The VPN permission wasn’t given"))
        finish()
    }
}

// The VPN: every IPv4 address into the WireGuard client (relaywg), which owns the TUN descriptor.
class PeerTunVpn : VpnService() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) { close(); if (running === this) running = null; stopSelf(startId); return START_NOT_STICKY }
        val core = Core.get(this)
        val tun = core.peer.tun
        val cfg = tun.config()
        val lib = RelayWg.get()
        if (!tun.on || cfg == null || lib == null) { close(); stopSelf(); return START_NOT_STICKY }
        running = this
        try {
            val name = core.peer.peerName.ifEmpty { tr("the other phone") }
            val b = Builder()
                .setSession(tr("{name}’s internet", "name" to name))
                .addAddress(cfg.address, cfg.prefix)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(cfg.dns)
                .setMtu(cfg.mtu)
                .addDisallowedApplication(packageName) // the session and the tunnel's UDP to the other phone stay direct
                .setConfigureIntent(Notify.openApp(this))
            // No IPv6 address, route or DNS: Android blocks IPv6 for the apps in this VPN (no leak).
            val pfd = b.establish() ?: throw Exception(tr("Android didn’t start the VPN (the permission was taken back?)"))
            val fd = pfd.detachFd() // the client owns it now (closes it on stop)
            worker.execute {
                val err = lib.startClient(fd, cfg.ipc)
                if (err != null) {
                    Log.w("TwinDesk", "peertun client: $err")
                    tun.vpnState(false, err)
                } else {
                    up = true
                    Log.i("TwinDesk", "peertun: tunnel to ${cfg.endpoint}, mtu ${cfg.mtu}")
                    tun.vpnState(true)
                }
            }
        } catch (e: Exception) {
            Log.w("TwinDesk", "peertun vpn: $e")
            close()
            running = null
            tun.vpnState(false, e.message ?: tr("Couldn’t start the VPN"))
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun close() {
        up = false
        worker.execute { RelayWg.get()?.stopClient() } // closes the TUN, and with it the VPN
    }

    override fun onRevoke() { // another VPN started, or it was switched off in Android's settings
        val had = up
        close()
        running = null
        if (had) Core.get(this).peer.tun.vpnState(false, tr("Another VPN took over, or the VPN was switched off in Android’s settings"))
        stopSelf()
    }

    override fun onDestroy() {
        if (running === this) { close(); running = null }
        super.onDestroy()
    }

    companion object {
        const val STOP = "com.twindesk.android.PEERTUN_VPN_STOP"
        @Volatile var running: PeerTunVpn? = null
        @Volatile private var up = false
        // The client's start and stop, one after the other in the order asked.
        private val worker = java.util.concurrent.Executors.newSingleThreadExecutor { r -> Thread(r, "td-peertun").apply { isDaemon = true } }

        fun stop(ctx: Context) {
            if (running == null) return
            runCatching { ctx.startService(Intent(ctx, PeerTunVpn::class.java).setAction(STOP)) }
        }
    }
}
