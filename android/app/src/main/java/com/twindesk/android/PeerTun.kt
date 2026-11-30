// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// The other phone's internet for every app on this one (Connect with Android, Peer.kt): the "All
// apps (full tunnel)" choice next to PeerNet.kt's proxy. A WireGuard client here, the other phone's
// PhoneTun.kt endpoint there (the one a computer uses too), so every app's TCP and UDP leaves
// through the other phone's mobile data or Wi-Fi and through a VPN running there.
//   - Only when both phones can (peer.info's caps: "tun", a build with the relaywg library; the
//     client is native/relaywg/tdclient_linux.go in that same library, so one Go runtime).
//   - Switched on here: a fresh key pair; the public key goes over the TLS session only
//     (phonetun {on: true, key}); the other phone adds this phone as a peer (10.13.37.3/32) and
//     answers phonetun.state {state, port, key, for, addrs, vpn, address, dns, mtu} (for: the key it
//     answers; an answer for an earlier request is ignored).
//   - The VPN (PeerTunVpn), a foreground service from its start: that address, the IPv4 default
//     route, DNS 10.13.37.1 (the other end, answering from the other phone's resolver), its MTU.
//     TwinDesk itself stays outside (addDisallowedApplication), so the session and the tunnel's own
//     UDP to the other phone keep this phone's networks and nothing loops. IPv6 is blocked (no IPv6
//     address or route: Android blocks the family for the apps in the VPN), so nothing leaks around
//     the tunnel, as Relay's client does on Windows; apps fall back to IPv4.
//   - On once the first handshake is there; received and sent bytes in the card. No first handshake
//     within 20 s, or none for 3 minutes after: "not answering" (the VPN stays, so apps wait
//     instead of leaving by this phone's own network).
//   - Off here (the switch, Stop in the notification), the session ended, or the VPN taken back or
//     destroyed (even while it starts): the run ends (gen), the client stops, its keys go, and
//     phonetun {on: false}.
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
    @Volatile private var upAt = 0L // when the VPN came up (the first handshake's deadline counts from it)
    @Volatile private var stale = false // no first handshake in 20 s, or none for 3 minutes since
    // This run: stop() (the switch, revoke, destroy) moves it on, and whatever an earlier run's
    // start finishes with afterwards is undone (its client stopped) instead of showing on.
    @Volatile var gen = 0; private set
    private var ticker: ScheduledFuture<*>? = null

    // This build can be the client (the relaywg library is in it).
    val available: Boolean get() = RelayWg.available

    // off | ask (the VPN permission) | starting | on | lost (the other phone not answering) | error
    val state: String get() = when {
        !on -> if (error.isNotEmpty()) "error" else "off"
        error.isNotEmpty() || theirs.state == "error" -> "error"
        asking -> "ask"
        vpnUp && stale -> "lost"
        vpnUp && handshake > 0 -> "on"
        else -> "starting"
    }
    val why: String get() = error.ifEmpty { if (theirs.state == "error") theirs.why else "" }

    fun current(g: Int) = on && g == gen

    // The switch (Peer.setNetOn).
    fun set(v: Boolean) {
        if (!v) return userStop()
        if (on || !peer.connected || !peer.can("tun")) return
        if (!available) { error = tr("This build can’t make a tunnel"); core.changed(); return }
        error = ""
        theirs = PeerTunConfig.Theirs()
        val k = try { com.wireguard.crypto.KeyPair() } catch (e: Throwable) { error = e.message ?: tr("unknown"); core.changed(); return }
        keys = k
        gen++
        on = true
        peer.send(msg(Proto.T.PHONETUN, "on" to true, "key" to k.publicKey.toBase64()))
        Log.i("TwinDesk", "peertun: asked ${peer.peerName} for a full tunnel")
        val ctx = core.ctx
        if (VpnService.prepare(ctx) == null) launch(ctx)
        else {
            asking = true
            runCatching { ctx.startActivity(Intent(ctx, PeerTunActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                .onFailure { userStop(tr("Android didn’t let TwinDesk ask for the VPN permission")) }
        }
        tick()
        core.changed()
    }

    // The VPN permission is there: the VPN service, in the foreground at once (started from the
    // front: the switch or the consent's activity); the tunnel in it once the other phone's endpoint is.
    fun launch(from: Context = core.ctx) {
        asking = false
        if (!on) return
        runCatching { from.startForegroundService(Intent(from, PeerTunVpn::class.java).putExtra(PeerTunVpn.GEN, gen)) }
            .onFailure { userStop(it.message ?: tr("Couldn’t start the VPN")) }
        core.changed()
    }

    // From PeerTunVpn: it runs (in the foreground) for run g.
    fun serviceUp(g: Int) { if (current(g)) apply() }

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

    // From Peer.kt: the other phone's phonetun.state. An answer for another key (an earlier
    // request) isn't this run's.
    fun onState(m: JSONObject) {
        val forKey = m.str("for", 64)
        val mine = keys?.publicKey?.toBase64()
        if (forKey.isNotEmpty() && mine != null && forKey != mine) return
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

    // From PeerTunVpn, for run g: up, or down (why). A run that isn't current any more says nothing.
    fun vpnState(g: Int, up: Boolean, why: String = "") {
        if (!current(g)) return
        if (up) { vpnUp = true; upAt = System.currentTimeMillis(); stale = false; notifyOn(); core.changed(); return }
        userStop(why)
    }

    // (Re)starts the tunnel in the running VPN service when what it should run changed: the other
    // phone's endpoint came up, or came back with another key or port.
    private fun apply() {
        if (!on || asking) return
        val svc = PeerTunVpn.running ?: return // it calls serviceUp once it's in the foreground
        val c = config() ?: return
        if (c == started) return
        started = c
        handshake = 0
        vpnUp = false
        stale = false
        svc.bring(c, gen)
    }

    private fun stop() {
        on = false
        gen++
        asking = false
        vpnUp = false
        stale = false
        keys = null
        started = null
        theirs = PeerTunConfig.Theirs()
        rx = 0; tx = 0; handshake = 0
        ticker?.cancel(false)
        ticker = null
        PeerTunVpn.shutdown()
        Notify.nm(core.ctx).cancel(Notify.ID_PEERTUN)
    }

    // The tunnel's counters every 2 s while on (a redraw only when they changed), and whether the
    // other phone answers (PeerTunConfig.stale).
    private fun tick() {
        ticker?.cancel(false)
        ticker = core.bg.scheduleWithFixedDelay({
            if (!on || !vpnUp) return@scheduleWithFixedDelay
            val s = RelayWg.get()?.clientStats() ?: return@scheduleWithFixedDelay
            val lost = PeerTunConfig.stale(s[2], System.currentTimeMillis(), upAt)
            if (s[0] == rx && s[1] == tx && s[2] == handshake && lost == stale) return@scheduleWithFixedDelay
            val first = handshake == 0L && s[2] > 0
            if (lost != stale) Log.i("TwinDesk", "peertun: ${peer.peerName} " + if (lost) "isn't answering" else "answers again")
            rx = s[0]; tx = s[1]; handshake = s[2]; stale = lost
            if (first) Log.i("TwinDesk", "peertun: handshake with ${peer.peerName}")
            core.changed()
        }, 1, 2, TimeUnit.SECONDS)
    }

    // The VPN's foreground notification: connecting, then using.
    fun notification(ctx: Context, connecting: Boolean): Notification {
        val name = peer.peerName.ifEmpty { tr("the other phone") }
        return Notification.Builder(ctx, Notify.CH_LINK)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(if (connecting) tr("Connecting to {name}…", "name" to name) else tr("Using {name}’s internet", "name" to name))
            .setContentText(tr("All apps connect through {name}.", "name" to name))
            .setContentIntent(Notify.openApp(ctx))
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, tr("Stop"), Notify.action(ctx, ActionReceiver.PEERTUN_STOP, 25)).build())
            .build()
    }

    private fun notifyOn() {
        runCatching { Notify.nm(core.ctx).notify(Notify.ID_PEERTUN, notification(core.ctx, false)) }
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

    const val FIRST_HANDSHAKE_MS = 20_000L // as relaywg-client's handshakeTimeout
    const val STALE_HANDSHAKE_S = 180L // … and its handshakeStale

    // The other phone isn't answering: no first handshake FIRST_HANDSHAKE_MS after the VPN came up
    // (upAt), or the last one (seconds) older than STALE_HANDSHAKE_S.
    fun stale(lastHandshake: Long, nowMs: Long, upAt: Long): Boolean =
        if (lastHandshake <= 0) upAt > 0 && nowMs - upAt > FIRST_HANDSHAKE_MS
        else nowMs / 1000 - lastHandshake > STALE_HANDSHAKE_S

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

// Android's VPN permission, asked from the front; the VPN service is started from here too.
class PeerTunActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val tun = Core.get(this).peer.tun
        if (!tun.on) { finish(); return }
        val ask = VpnService.prepare(this)
        if (ask == null) { tun.launch(this); finish(); return }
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
        if (resultCode == RESULT_OK) tun.launch(this)
        else tun.userStop(tr("The VPN permission wasn’t given"))
        finish()
    }
}

// The VPN: every IPv4 address into the WireGuard client (relaywg). A foreground service from its
// start (VpnForeground); the tunnel comes later (bring), once the other phone's endpoint is on.
// The client's starts and stops run one after the other on one thread, each start for its run
// (PeerTun.gen): one that finishes after its run ended stops its client again.
// The TUN descriptor has exactly one closer: this side until relaywg's StartClient has it (the
// library's methods are checked before establish(), so nothing is detached for a library that
// can't take it; RelayWg.startClient closes it when the call never reached the library), the
// library from then on, on success and on failure.
class PeerTunVpn : VpnService() {
    @Volatile private var gen = -1

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val tun = Core.get(this).peer.tun
        VpnForeground.start(this, Notify.ID_PEERTUN, tun.notification(this, true)) // first: Android wants it within seconds
        val g = intent?.getIntExtra(GEN, -1) ?: -1
        if (!tun.current(g)) { VpnForeground.stop(this); stopSelf(startId); return START_NOT_STICKY } // switched off meanwhile
        running = this
        gen = g
        tun.serviceUp(g)
        return START_NOT_STICKY
    }

    // Establishes the VPN with c and starts the client in it, for run g.
    fun bring(c: PeerTunConfig.Client, g: Int) {
        val core = Core.get(this)
        val tun = core.peer.tun
        worker.execute {
            if (!tun.current(g)) return@execute
            val lib = RelayWg.get()
            if (lib == null || !lib.canClient) { tun.vpnState(g, false, tr("This build’s tunnel library is too old")); return@execute }
            lib.stopClient() // a previous configuration's (its TUN goes with it)
            val pfd = try {
                val name = core.peer.peerName.ifEmpty { tr("the other phone") }
                Builder()
                    .setSession(tr("{name}’s internet", "name" to name))
                    .addAddress(c.address, c.prefix)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer(c.dns)
                    .setMtu(c.mtu)
                    .addDisallowedApplication(packageName) // the session and the tunnel's UDP to the other phone stay direct
                    .setConfigureIntent(Notify.openApp(this))
                    // No IPv6 address, route or DNS: Android blocks IPv6 for the apps in this VPN (no leak).
                    .establish()
            } catch (e: Exception) { Log.w("TwinDesk", "peertun vpn: $e"); null }
            if (pfd == null) { tun.vpnState(g, false, tr("Android didn’t start the VPN (the permission was taken back?)")); return@execute }
            if (!tun.current(g)) { runCatching { pfd.close() }; return@execute } // ended while establishing: still ours to close
            val err = lib.startClient(pfd, c.ipc) // from here on it's closed by the library (or by startClient, see there)
            if (err != null) {
                Log.w("TwinDesk", "peertun client: $err")
                tun.vpnState(g, false, err)
            } else if (!tun.current(g)) {
                lib.stopClient() // stopped, revoked or destroyed while it started: not shown as on
            } else {
                Log.i("TwinDesk", "peertun: tunnel to ${c.endpoint}, mtu ${c.mtu}")
                tun.vpnState(g, true)
            }
        }
    }

    override fun onRevoke() { // another VPN started, or it was switched off in Android's settings: even while starting
        Core.get(this).peer.tun.vpnState(gen, false, tr("Another VPN took over, or the VPN was switched off in Android’s settings"))
        end()
    }

    override fun onDestroy() {
        if (running === this) { // not by our own Stop: Android ended it
            Core.get(this).peer.tun.vpnState(gen, false, tr("The VPN stopped"))
            end()
        }
        super.onDestroy()
    }

    private fun end() {
        if (running === this) running = null
        worker.execute { RelayWg.get()?.stopClient() } // closes the TUN, and with it the VPN
        VpnForeground.stop(this)
        stopSelf()
    }

    companion object {
        const val GEN = "gen"
        @Volatile var running: PeerTunVpn? = null
        // The client's start and stop, one after the other in the order asked.
        private val worker = java.util.concurrent.Executors.newSingleThreadExecutor { r -> Thread(r, "td-peertun").apply { isDaemon = true } }
        private val main = android.os.Handler(android.os.Looper.getMainLooper())

        // Off (PeerTun.stop): the client and the service, whatever state they're in.
        fun shutdown() {
            worker.execute { if (RelayWg.available) RelayWg.get()?.stopClient() }
            val s = running ?: return
            running = null
            main.post { VpnForeground.stop(s); s.stopSelf() }
        }
    }
}
