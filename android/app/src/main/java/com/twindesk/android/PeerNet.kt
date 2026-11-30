// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// The other phone's internet on this one (Connect with Android, Peer.kt): this phone's apps that
// follow Android's proxy (browsers, most apps' HTTPS) make their connections through the other
// phone, so they leave through its mobile data or Wi-Fi and through a VPN running there (NetBird,
// WireGuard, a work VPN). The other half is PhoneNet.kt there, the relay the computers use (#361);
// this is shared/phonenet.js's client half, on a phone.
//   - Only with a phone that says it can (peer.info's caps: "net"); either phone can ask the other.
//   - Switched on here (Use <name>'s internet): a fresh token goes over the session, and only there
//     (phonenet {on: true, token}); its relay answers phonenet.state {can, state, why, port, addrs, vpn}.
//   - Here: 127.0.0.1:<port>, HTTP (CONNECT and plain requests) and SOCKS5 on the same port. Each
//     connection is one TCP connection the other phone opens, after
//     TDN1 <nonce> <host> <port> <HMAC(token, "c<nonce> <host> <port>")> and its OK. The names are
//     looked up there, so its VPN's private names work.
//   - The apps find the proxy through a VPN that routes nothing (PeerNetVpn): a private address, no
//     routes, only Builder.setHttpProxy, so Android gives the apps that proxy and every packet keeps
//     this phone's own networks. TwinDesk itself stays outside. Android asks once for the VPN
//     permission (PeerNetActivity). Apps that ignore the proxy (some games, UDP) stay on this phone's
//     own internet.
//   - Off here (the switch, Stop in the notification), the session ended, or the VPN taken back
//     (another VPN started, Android's settings): the VPN stops, the proxy closes with every
//     connection, and phonenet {on: false}.
package com.twindesk.android

import android.app.Activity
import android.app.Notification
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.Collections

class PeerNet(private val core: Core, private val peer: Peer) {
    // The other phone's relay, as its phonenet.state says.
    data class Theirs(val state: String = "off", val why: String = "", val port: Int = 0, val addrs: List<String> = emptyList(), val vpn: Boolean = false)

    @Volatile var on = false; private set // switched on here, for this session
    @Volatile var theirs = Theirs(); private set
    @Volatile private var vpnUp = false
    @Volatile private var asking = false
    @Volatile private var error = ""
    @Volatile private var token = ""
    @Volatile private var server: ServerSocket? = null
    // This run: stop() (the switch, revoke, destroy) moves it on; the VPN service's late news for an
    // earlier run is ignored instead of showing on.
    @Volatile var gen = 0; private set
    private val open: MutableSet<Socket> = Collections.synchronizedSet(HashSet())

    val port get() = server?.localPort ?: 0
    // off | ask (the VPN permission) | starting | on | error
    val state: String get() = when {
        !on -> if (error.isNotEmpty()) "error" else "off"
        error.isNotEmpty() || theirs.state == "error" -> "error"
        asking -> "ask"
        vpnUp && theirs.state == "on" && theirs.port > 0 -> "on"
        else -> "starting"
    }
    val why: String get() = error.ifEmpty { if (theirs.state == "error") theirs.why else "" }

    fun current(g: Int) = on && g == gen

    // The switch.
    fun set(v: Boolean) {
        if (!v) return userStop()
        if (on || !peer.connected || !peer.can("net")) return
        error = ""
        theirs = Theirs()
        try { listen() } catch (e: Exception) { error = e.message ?: tr("Couldn’t start the proxy"); core.changed(); return }
        token = Proto.randomHex(32)
        gen++
        on = true
        peer.send(msg(Proto.T.PHONENET, "on" to true, "token" to token))
        Log.i("TwinDesk", "peernet: asked ${peer.peerName} to share its internet (proxy 127.0.0.1:$port)")
        val ctx = core.ctx
        if (VpnService.prepare(ctx) == null) launch(ctx)
        else {
            asking = true
            runCatching { ctx.startActivity(Intent(ctx, PeerNetActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                .onFailure { userStop(tr("Android didn’t let TwinDesk ask for the VPN permission")) }
        }
        core.changed()
    }

    // The VPN permission is there: the VPN, with the proxy in it, a foreground service started from
    // the front (the switch, or the consent's activity).
    fun launch(from: Context = core.ctx) {
        asking = false
        if (!on) return
        runCatching { from.startForegroundService(Intent(from, PeerNetVpn::class.java).putExtra(PeerNetVpn.GEN, gen)) }
            .onFailure { userStop(it.message ?: tr("Couldn’t start the VPN")) }
        core.changed()
    }

    // Off here: the switch, Stop, the permission refused, the VPN taken back (why).
    fun userStop(why: String = "") {
        val was = on
        stop()
        error = why
        if (was && peer.connected) peer.send(msg(Proto.T.PHONENET, "on" to false))
        core.changed()
    }

    // From Peer.kt: the session ended (nothing to tell the other phone).
    fun ended() {
        if (!on && server == null && error.isEmpty()) return
        stop()
        error = ""
        core.changed()
    }

    // From Peer.kt: the other phone's phonenet.state.
    fun onState(m: JSONObject) {
        val a = m.optJSONArray("addrs")
        val addrs = (0 until (a?.length() ?: 0)).map { a!!.optString(it) }.filter { IPV4.matches(it) }.take(8)
        val p = m.optInt("port")
        theirs = Theirs(m.str("state", 10).takeIf { it in setOf("off", "on", "error") } ?: "off", m.str("why", 200), if (p in 1..65535) p else 0, addrs, m.optBoolean("vpn"))
        core.changed()
    }

    // From PeerNetVpn, for run g: up, or down (why). A run that isn't current any more says nothing.
    fun vpnState(g: Int, up: Boolean, why: String = "") {
        if (!current(g)) return
        if (up) { vpnUp = true; notifyOn(); core.changed(); return }
        userStop(why)
    }

    private fun stop() {
        on = false
        gen++
        asking = false
        vpnUp = false
        token = ""
        theirs = Theirs()
        PeerNetVpn.shutdown()
        Notify.nm(core.ctx).cancel(Notify.ID_PEERNET)
        runCatching { server?.close() }
        server = null
        synchronized(open) { for (s in open) runCatching { s.close() }; open.clear() }
    }

    private fun notifyOn() {
        runCatching { Notify.nm(core.ctx).notify(Notify.ID_PEERNET, notification(core.ctx, false)) }
    }

    // The VPN's foreground notification: connecting, then using.
    fun notification(ctx: Context, connecting: Boolean): Notification {
        val name = peer.peerName.ifEmpty { tr("the other phone") }
        return Notification.Builder(ctx, Notify.CH_LINK)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle(if (connecting) tr("Connecting to {name}…", "name" to name) else tr("Using {name}’s internet", "name" to name))
                .setContentText(tr("Apps that follow Android’s proxy connect through {name}.", "name" to name))
                .setContentIntent(Notify.openApp(ctx))
                .setOngoing(true)
                .addAction(Notification.Action.Builder(null, tr("Stop"), Notify.action(ctx, ActionReceiver.PEERNET_STOP, 24)).build())
                .build()
    }

    // ---- the proxy here ----

    private fun listen() {
        if (server != null) return
        val s = ServerSocket()
        s.reuseAddress = true
        s.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 64)
        server = s
        Thread({ acceptLoop(s) }, "peernet").apply { isDaemon = true }.start()
    }

    private fun acceptLoop(s: ServerSocket) {
        while (!s.isClosed) {
            val c = try { s.accept() } catch (e: Exception) { break }
            Thread({ serve(c) }, "peernet-c").apply { isDaemon = true }.start()
        }
    }

    private fun serve(c: Socket) {
        open.add(c)
        var up: Socket? = null
        try {
            c.tcpNoDelay = true
            c.soTimeout = 30_000
            val ins = BufferedInputStream(c.getInputStream())
            val out = c.getOutputStream()
            ins.mark(1)
            val first = ins.read()
            if (first < 0) return
            ins.reset()
            if (first == 5) {
                val (host, port) = PeerNetProxy.readSocks(ins, out) ?: return
                up = try { dial(host, port) } catch (e: Exception) { out.write(PeerNetProxy.SOCKS_FAIL); out.flush(); return }
                out.write(PeerNetProxy.SOCKS_OK)
                out.flush()
            } else {
                val head = PeerNetProxy.readHead(ins) ?: return
                when (val r = PeerNetProxy.parseHead(head)) {
                    null -> { out.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".toByteArray()); out.flush(); return }
                    is PeerNetProxy.Req.Connect -> {
                        up = try { dial(r.host, r.port) } catch (e: Exception) { bad(out, e); return }
                        out.write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
                        out.flush()
                    }
                    is PeerNetProxy.Req.Plain -> {
                        up = try { dial(r.host, r.port) } catch (e: Exception) { bad(out, e); return }
                        up.getOutputStream().write(r.head.toByteArray(Charsets.ISO_8859_1))
                    }
                }
            }
            val u = up
            open.add(u)
            c.soTimeout = 0
            val back = Thread({ pump(u.getInputStream(), out); runCatching { c.shutdownOutput() } }, "peernet-down").apply { isDaemon = true; start() }
            pump(ins, u.getOutputStream())
            runCatching { u.shutdownOutput() }
            back.join()
        } catch (_: Exception) {
        } finally {
            runCatching { c.close() }
            up?.let { runCatching { it.close() }; open.remove(it) }
            open.remove(c)
        }
    }

    private fun bad(out: OutputStream, e: Exception) {
        runCatching {
            out.write("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nThrough ${peer.peerName.ifEmpty { "the other phone" }}: ${e.message}\n".toByteArray())
            out.flush()
        }
    }

    // Where the other phone is: the session's own address first, then the addresses it gave.
    private fun targets(): List<String> {
        val out = ArrayList<String>()
        val a = (peer.peerAddress() ?: "").removePrefix("::ffff:")
        if (IPV4.matches(a) && !a.startsWith("127.")) out += a
        for (x in theirs.addrs) if (x !in out) out += x
        return out
    }

    // One connection through the other phone to host:port: a socket already past its OK.
    private fun dial(host: String, port: Int): Socket {
        val tok = token
        val relay = theirs.port
        val targets = targets()
        if (!on || tok.isEmpty() || relay <= 0 || targets.isEmpty()) throw Exception(tr("the other phone isn’t sharing"))
        if (!PeerNetProxy.HOST_RE.matches(host) || port !in 1..65535) throw Exception("bad address")
        var why = "the other phone didn’t answer"
        for (ip in targets) {
            val s = Socket()
            try {
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(ip, relay), CONNECT_MS)
                s.soTimeout = CONNECT_MS
                val out = s.getOutputStream()
                out.write(PeerNetProxy.hello(tok, Proto.randomHex(16), host, port).toByteArray(Charsets.ISO_8859_1))
                out.flush()
                val line = PeerNetProxy.readLine(s.getInputStream(), 200)?.trim() ?: throw Exception("closed")
                if (line == "OK") { s.soTimeout = 0; return s }
                runCatching { s.close() }
                if (line.startsWith("ERR")) throw RelayRefused(line.removePrefix("ERR").trim().ifEmpty { "refused" })
                why = "bad answer"
            } catch (e: RelayRefused) {
                throw e
            } catch (e: Exception) {
                runCatching { s.close() }
                why = e.message ?: e.javaClass.simpleName
            }
        }
        throw Exception(why)
    }

    private class RelayRefused(why: String) : Exception(why)

    private fun pump(i: InputStream, o: OutputStream) {
        val buf = ByteArray(32 * 1024)
        try {
            while (true) {
                val n = i.read(buf)
                if (n < 0) break
                o.write(buf, 0, n)
                o.flush()
            }
        } catch (_: Exception) {}
    }

    companion object {
        private const val CONNECT_MS = 12_000
        private val IPV4 = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")
    }
}

// The proxy's requests and TDN1's hello, apart from the sockets (PeerNetTest).
object PeerNetProxy {
    val HOST_RE = Regex("^[A-Za-z0-9._:\\-\\[\\]]{1,253}$")
    val SOCKS_OK = byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)
    val SOCKS_FAIL = byteArrayOf(5, 4, 0, 1, 0, 0, 0, 0, 0, 0)
    private val DROP = Regex("^(proxy-connection|connection|keep-alive|proxy-authorization):", RegexOption.IGNORE_CASE)

    sealed class Req {
        data class Connect(val host: String, val port: Int) : Req()
        // A plain request, its head rewritten for the server: path only, Connection: close.
        data class Plain(val host: String, val port: Int, val head: String) : Req()
    }

    // What the relay checks (PhoneNet.serve): TDN1 <nonce> <host> <port> <HMAC(token, "c<nonce> <host> <port>")>.
    fun hello(token: String, nonce: String, host: String, port: Int) = "TDN1 $nonce $host $port ${PhoneNet.hmac(token, "c$nonce $host $port")}\n"

    fun readLine(ins: InputStream, max: Int): String? {
        val sb = StringBuilder()
        while (sb.length < max) {
            val b = ins.read()
            if (b < 0) return null
            if (b == '\n'.code) return sb.toString()
            sb.append(b.toChar())
        }
        return null
    }

    // An HTTP request's head, up to its empty line (not included); null when it closes or is too big.
    fun readHead(ins: InputStream, max: Int = 65536): String? {
        val b = ByteArrayOutputStream()
        var tail = 0
        while (b.size() < max) {
            val c = ins.read()
            if (c < 0) return null
            b.write(c)
            tail = (tail shl 8) or c
            if (tail == 0x0d0a0d0a) return b.toString("ISO-8859-1").dropLast(4)
        }
        return null
    }

    // CONNECT host:port, or a plain http:// request with its whole URL; null for anything else.
    fun parseHead(head: String): Req? {
        val lines = head.split("\r\n")
        val parts = lines[0].split(' ')
        if (parts.size < 2) return null
        val method = parts[0]
        val target = parts[1]
        val version = parts.getOrNull(2) ?: "HTTP/1.1"
        if (method == "CONNECT") {
            val m = Regex("^\\[?([^\\]]+?)\\]?:(\\d{1,5})$").find(target) ?: return null
            val port = m.groupValues[2].toInt()
            if (port !in 1..65535 || !HOST_RE.matches(m.groupValues[1])) return null
            return Req.Connect(m.groupValues[1], port)
        }
        if (!Regex("^[A-Z]{3,10}$").matches(method)) return null
        val u = runCatching { URI(target) }.getOrNull() ?: return null
        if (u.scheme?.lowercase() != "http") return null
        val host = (u.host ?: return null).removePrefix("[").removeSuffix("]")
        if (!HOST_RE.matches(host)) return null
        val port = if (u.port == -1) 80 else u.port
        if (port !in 1..65535) return null
        val path = (u.rawPath ?: "").ifEmpty { "/" } + (u.rawQuery?.let { "?$it" } ?: "")
        val keep = lines.drop(1).filter { it.isNotEmpty() && !DROP.containsMatchIn(it) }
        return Req.Plain(host, port, (listOf("$method $path $version") + keep + listOf("Connection: close", "", "")).joinToString("\r\n"))
    }

    // SOCKS5 without authentication (127.0.0.1 only): CONNECT by name, IPv4 or IPv6. Answers the
    // greeting; the request's answer is the caller's (SOCKS_OK, SOCKS_FAIL) unless it's refused here.
    fun readSocks(ins: InputStream, out: OutputStream): Pair<String, Int>? {
        fun byte(): Int { val b = ins.read(); if (b < 0) throw java.io.EOFException(); return b }
        fun bytes(n: Int) = ByteArray(n) { byte().toByte() }
        return try {
            if (byte() != 5) return null
            val n = byte()
            bytes(n)
            out.write(byteArrayOf(5, 0)); out.flush()
            if (byte() != 5) return null
            val cmd = byte()
            byte()
            val atyp = byte()
            val host = when (atyp) {
                1 -> bytes(4).joinToString(".") { (it.toInt() and 0xff).toString() }
                3 -> String(bytes(byte()), Charsets.ISO_8859_1)
                4 -> bytes(16).toList().chunked(2).joinToString(":") { "%02x%02x".format(it[0].toInt() and 0xff, it[1].toInt() and 0xff) }
                else -> return null
            }
            val port = (byte() shl 8) or byte()
            if (cmd != 1) { out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush(); return null } // CONNECT only
            host to port
        } catch (_: java.io.EOFException) { null }
    }
}

// Android's VPN permission, asked from the front.
class PeerNetActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val net = Core.get(this).peer.net
        if (!net.on) { finish(); return }
        val ask = VpnService.prepare(this)
        if (ask == null) { net.launch(this); finish(); return }
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(ask, 1) }.onFailure {
            net.userStop(tr("Android didn’t let TwinDesk ask for the VPN permission"))
            finish()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        val net = Core.get(this).peer.net
        if (resultCode == RESULT_OK) net.launch(this)
        else net.userStop(tr("The VPN permission wasn’t given"))
        finish()
    }
}

// The VPN: no routes, nothing goes through it; it only carries the proxy (127.0.0.1:<port>, PeerNet)
// to the apps. A private address of its own, since Android wants one. A foreground service from its
// start (VpnForeground), for one run of PeerNet (gen).
class PeerNetVpn : VpnService() {
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var gen = -1

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val net = Core.get(this).peer.net
        VpnForeground.start(this, Notify.ID_PEERNET, net.notification(this, true)) // first: Android wants it within seconds
        val g = intent?.getIntExtra(GEN, -1) ?: -1
        val port = net.port
        if (!net.current(g) || port <= 0) { VpnForeground.stop(this); stopSelf(startId); return START_NOT_STICKY } // switched off meanwhile
        close()
        running = this
        gen = g
        try {
            val name = Core.get(this).peer.peerName.ifEmpty { tr("the other phone") }
            val b = Builder()
                .setSession(tr("{name}’s internet", "name" to name))
                .addAddress(ADDR, 32)
                .setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port))
                .addDisallowedApplication(packageName) // TwinDesk's own connections, the session's and the relay's, stay direct
                .setConfigureIntent(Notify.openApp(this))
                .allowFamily(OsConstants.AF_INET6) // no route either way: IPv6 isn't blocked, it keeps this phone's networks
            // The default network's DNS servers (no route: still reached through it), so the apps that
            // don't use the proxy look names up as before.
            dnsOfDefault().forEach { runCatching { b.addDnsServer(it) } }
            tun = b.establish() ?: throw Exception(tr("Android didn’t start the VPN (the permission was taken back?)"))
            if (!net.current(g)) { end(); return START_NOT_STICKY } // ended while establishing
            net.vpnState(g, true)
        } catch (e: Exception) {
            Log.w("TwinDesk", "peernet vpn: $e")
            net.vpnState(g, false, e.message ?: "couldn’t start the VPN")
            end()
        }
        return START_NOT_STICKY
    }

    // The default network's DNS servers, so name lookups of the apps it covers go on as they did.
    private fun dnsOfDefault(): List<InetAddress> = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java)
        cm.getLinkProperties(cm.activeNetwork)?.dnsServers ?: emptyList()
    }.getOrDefault(emptyList())

    fun close() {
        runCatching { tun?.close() }
        tun = null
    }

    override fun onRevoke() { // another VPN started, or it was switched off in Android's settings: even while starting
        Core.get(this).peer.net.vpnState(gen, false, tr("Another VPN took over, or the VPN was switched off in Android’s settings"))
        end()
    }

    override fun onDestroy() {
        if (running === this) Core.get(this).peer.net.vpnState(gen, false, tr("The VPN stopped")) // Android ended it, not our Stop
        close()
        if (running === this) running = null
        super.onDestroy()
    }

    private fun end() {
        close()
        if (running === this) running = null
        VpnForeground.stop(this)
        stopSelf()
    }

    companion object {
        const val GEN = "gen"
        const val ADDR = "10.111.222.1"
        @Volatile var running: PeerNetVpn? = null
        private val main = android.os.Handler(android.os.Looper.getMainLooper())

        // Off (PeerNet.stop): the VPN and the service.
        fun shutdown() {
            val s = running ?: return
            running = null
            main.post { s.close(); VpnForeground.stop(s); s.stopSelf() }
        }
    }
}
