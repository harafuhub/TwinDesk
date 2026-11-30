// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// This phone's internet for every app on the computer (shared/phonetun.js there): the "All apps"
// half of the Phone's internet, next to PhoneNet.kt's proxy. The computer runs a WireGuard tunnel
// to this phone (relaywg-client.exe, a WinTun adapter with its default route); here a userspace
// WireGuard endpoint with a gVisor network stack (native/relaywg, from Relay by Mahdi Mortazavi,
// GPL-3.0) turns the computer's TCP and UDP into ordinary sockets of this app, so they leave by
// this phone's mobile data or Wi-Fi and through a VPN running here, as PhoneNet's do.
//   - As a session starts this says whether it can (phonetun.state {can}): can is false in a build
//     without the relaywg library (native/relaywg/build-aar.ps1 makes it).
//   - The computer asks (phonetun {on: true, key}) with its WireGuard public key: a fresh key pair
//     here, the endpoint on a UDP port of its own (51820…), the computer as its one peer
//     (10.13.37.2/32, as in Relay), said back with this phone's public key, its addresses (Wi-Fi,
//     hotspot) and whether a VPN is up. Keys only travel on the TLS session; nothing is paired.
//   - DNS: the computer asks 10.13.37.1 (this end of the tunnel), which answers from the resolver
//     of the VPN here when one is up, else of the active network.
//   - phonetun {on: false}, the session ending, or an error: the endpoint stops and its keys go.
//   - A phone on Connect with Android asks the same on its session (Peer.kt: fromPeer; PeerTun.kt
//     there is the client) and gets its phonetun.state there, with 10.13.37.3/32. The computer and
//     that phone share the one endpoint, each its own peer (added and removed while it runs), so
//     either can come and go without cutting the other; the endpoint stops when neither uses it.
//   - The process stays up through TwinService (connectedDevice), which runs while the computer is
//     connected, so there is no foreground service of its own.
package com.twindesk.android

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONArray
import org.json.JSONObject
import java.lang.reflect.Method
import java.net.Inet4Address
import java.net.NetworkInterface

class PhoneTun(core: Core) : Feature(core) {
    private val PC = PhoneTunConfig.PC
    private val PEER = PhoneTunConfig.PEER
    // Who asked: the computer (its session) and the phone on Connect with Android (Peer.kt: fromPeer),
    // each with its WireGuard public key (base64). One endpoint serves both, each its own peer and
    // /32 (PhoneTunConfig.address), so neither stops the other.
    private val want = HashMap<String, String>()
    // … and what the endpoint has now (keys by who), and why one couldn't be added.
    private val applied = HashMap<String, String>()
    private val errs = HashMap<String, String>()
    @Volatile var state = "off"; private set // the endpoint: off | starting | on | error
    @Volatile private var why = ""
    @Volatile private var port = 0
    @Volatile private var myKey = "" // this phone's public key (base64) while it's on
    @Volatile private var dns = ""
    private val lastSent = HashMap<String, String>()
    private val lock = Any()

    override fun onWelcome(host: Host) {
        release(PC)
        synchronized(lock) { lastSent.remove(PC) }
        tell(PC)
    }

    override fun onClosed() {
        release(PC)
        synchronized(lock) { lastSent.remove(PC) }
    }

    override fun onMessage(t: String, m: JSONObject): Boolean {
        if (t != Proto.T.PHONETUN) return false
        // {ask: true}: the computer selected this phone again (Multi-device) and wants its state, which
        // it said to nobody; nothing else changes.
        if (m.optBoolean("ask") && !m.has("on")) { synchronized(lock) { lastSent.remove(PC) }; tell(PC); return true }
        ask(PC, m)
        return true
    }

    // From Peer.kt: the other phone's phonetun {on, key}, on its session (PeerTun.kt there).
    fun fromPeer(m: JSONObject) = ask(PEER, m)

    // From Peer.kt: that session ended.
    fun peerEnded() {
        synchronized(lock) { lastSent.remove(PEER); if (PEER !in want && PEER !in errs) return }
        release(PEER)
        core.changed()
    }

    // The phone on Connect with Android uses this phone's internet through the tunnel.
    val peerOn: Boolean get() = synchronized(lock) { stateFor(PEER) } == "on"

    private fun ask(who: String, m: JSONObject) {
        val key = PhoneTunConfig.pcKey(m.optBoolean("on"), m.str("key", 64))
        synchronized(lock) {
            errs.remove(who)
            if (key == null) want.remove(who) else want[who] = key
        }
        tell(who)
        core.changed()
        core.bg.execute { sync() }
    }

    private fun release(who: String) {
        val had = synchronized(lock) { errs.remove(who); want.remove(who) != null || who in applied }
        if (had) core.bg.execute { sync() }
    }

    // The endpoint made to match what's asked: started with every peer, peers added or removed while
    // it runs, stopped when nobody wants it. On core.bg.
    private fun sync() {
        synchronized(lock) {
            val w = HashMap(want)
            if (w.isEmpty()) { stopLocked(); return@synchronized }
            val lib = RelayWg.get()
            if (lib == null) { failLocked(w.keys, "This build has no tunnel library (relaywg)"); return@synchronized }
            if (port == 0) {
                state = "starting"
                val pair = try { com.wireguard.crypto.KeyPair() } catch (e: Throwable) { failLocked(w.keys, "No WireGuard keys: ${e.message}"); return@synchronized }
                val peers = w.map { (who, k) -> PhoneTunConfig.toHex(k) to PhoneTunConfig.address(who) }
                var err = ""
                for (p in PhoneTunConfig.PORTS) {
                    err = lib.start(PhoneTunConfig.serverIpc(pair.privateKey.toHex(), p, peers)) ?: run { port = p; "" }
                    if (err.isEmpty()) break
                }
                if (port == 0) { failLocked(w.keys, err.ifEmpty { "The tunnel didn’t start" }); return@synchronized }
                dns = phoneDns()
                lib.setDns(dns)
                myKey = pair.publicKey.toBase64()
                applied.clear()
                applied.putAll(w)
                for (x in w.keys) errs.remove(x)
                state = "on"
                why = ""
            } else {
                for (op in PhoneTunConfig.ops(applied, w)) {
                    val k = PhoneTunConfig.toHex(op.key)
                    if (op.add) {
                        val e = lib.addPeer(k, PhoneTunConfig.address(op.who))
                        if (e == null) { applied[op.who] = op.key; errs.remove(op.who) } else errs[op.who] = e
                    } else {
                        lib.removePeer(k)
                        applied.remove(op.who)
                    }
                }
            }
        }
        tellAll()
        core.changed()
    }

    private fun failLocked(who: Collection<String>, w: String) {
        if (RelayWg.available) RelayWg.get()?.stop()
        port = 0
        myKey = ""
        applied.clear()
        state = "error"
        why = w
        for (x in who) errs[x] = w
    }

    private fun stopLocked() {
        if (RelayWg.available && (port != 0 || state != "off")) RelayWg.get()?.stop()
        port = 0
        myKey = "" // the private key was only ever in the endpoint (and the KeyPair, now unreachable)
        dns = ""
        applied.clear()
        state = "off"
        why = ""
    }

    // What one of them is told: off until it asks; on once its peer is in the endpoint.
    private fun stateFor(who: String): String = when {
        who !in want -> "off"
        who in errs -> "error"
        port > 0 && applied[who] == want[who] -> "on"
        else -> "starting"
    }

    private fun tellAll() { tell(PC); tell(PEER) }

    fun tell(who: String = PC) {
        val toPeer = who == PEER
        if (if (toPeer) !core.peer.connected else !core.link.connected) return
        val m = synchronized(lock) {
            val st = stateFor(who)
            val on = st == "on"
            msg(Proto.T.PHONETUN_STATE, "can" to RelayWg.available, "state" to st, "why" to (errs[who] ?: ""),
                "port" to (if (on) port else 0), "key" to (if (on) myKey else ""), "for" to (want[who] ?: ""), "addrs" to JSONArray(addrs()), "vpn" to vpnUp(),
                "address" to PhoneTunConfig.address(who), "dns" to PhoneTunConfig.SERVER_ADDRESS, "mtu" to PhoneTunConfig.MTU)
                .takeIf { m -> m.toString().let { s -> if (lastSent[who] == s) false else { lastSent[who] = s; true } } }
        } ?: return
        if (toPeer) core.peer.send(m) else core.send(m)
    }

    // As PhoneNet: this phone's IPv4 addresses on its Wi-Fi, hotspot and USB tethering.
    private fun addrs(): List<String> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback && !it.isVirtual && !it.name.startsWith("tun") && !it.name.startsWith("rmnet") && !it.name.startsWith("ccmni") }
            .flatMap { i -> i.inetAddresses.toList().filterIsInstance<Inet4Address>().map { it.hostAddress ?: "" } }
            .filter { it.isNotEmpty() }.take(8)
    }.getOrDefault(emptyList())

    private fun vpnUp(): Boolean = runCatching {
        val cm = core.ctx.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    }.getOrDefault(false)

    // The resolver this phone's own lookups use: the VPN's when one is up (its private names), else the active network's.
    private fun phoneDns(): String = runCatching {
        val cm = core.ctx.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        val vpn = cm.allNetworks.firstOrNull { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        val lists = listOfNotNull(vpn, cm.activeNetwork).map { n -> cm.getLinkProperties(n)?.dnsServers.orEmpty().filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress } }
        PhoneTunConfig.pickDns(lists)
    }.getOrDefault(PhoneTunConfig.FALLBACK_DNS)
}

// What the tunnel's settings are, without Android (PhoneTunTest).
object PhoneTunConfig {
    // As Relay's (WgConfig.kt, relaywg.go's tunnelAddress, relaywg-client's -address): this end, the computer's.
    const val SERVER_ADDRESS = "10.13.37.1"
    const val CLIENT_ADDRESS = "10.13.37.2/32"
    // The phone on Connect with Android, beside the computer on the same endpoint (TwinDesk's, not Relay's).
    const val PEER_ADDRESS = "10.13.37.3/32"
    const val PC = "pc"
    const val PEER = "peer"
    const val MTU = 1420
    const val FALLBACK_DNS = "1.1.1.1"
    val PORTS = (51820..51829).toList()
    private val B64_KEY = Regex("^[A-Za-z0-9+/]{43}=$")

    // The computer's public key from phonetun {on, key}: null for off or a key that isn't one.
    fun pcKey(on: Boolean, key: String): String? = if (on && B64_KEY.matches(key) && runCatching { toHex(key) }.isSuccess) key else null

    fun address(who: String) = if (who == PEER) PEER_ADDRESS else CLIENT_ADDRESS

    // wireguard-go's IPC (what relaywg.Start takes): hex keys, interface first, then the one peer.
    fun serverIpc(privateHex: String, port: Int, peerHex: String): String = serverIpc(privateHex, port, listOf(peerHex to CLIENT_ADDRESS))

    // … with each peer (hex key to its address).
    fun serverIpc(privateHex: String, port: Int, peers: List<Pair<String, String>>): String = buildString {
        append("private_key=$privateHex\nlisten_port=$port\n")
        for ((k, a) in peers) append("public_key=$k\nallowed_ip=$a\n")
    }

    // What changes in a running endpoint (who to key, base64): the ones gone or with a new key
    // removed first, then the new ones added.
    data class Op(val who: String, val key: String, val add: Boolean)
    fun ops(applied: Map<String, String>, want: Map<String, String>): List<Op> =
        applied.filter { (who, k) -> want[who] != k }.map { (who, k) -> Op(who, k, false) } +
            want.filter { (who, k) -> applied[who] != k }.map { (who, k) -> Op(who, k, true) }

    // relaywg's ClientStats ("rx tx handshake"): three numbers, zeros for anything else.
    fun parseStats(s: String?): LongArray =
        s?.trim()?.split(' ')?.mapNotNull { it.toLongOrNull() }?.takeIf { it.size == 3 }?.toLongArray() ?: LongArray(3)

    fun toHex(base64Key: String): String {
        val raw = java.util.Base64.getDecoder().decode(base64Key)
        require(raw.size == 32) { "not a 32-byte WireGuard key" }
        return raw.joinToString("") { "%02x".format(it) }
    }

    // The first IPv4 resolver of the first list that has one (VPN, then the active network).
    fun pickDns(lists: List<List<String>>): String =
        lists.firstNotNullOfOrNull { l -> l.firstOrNull { it.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) && it != "0.0.0.0" } } ?: FALLBACK_DNS
}

// The gomobile-built library (android/app/libs/relaywg.aar, native/relaywg): looked up by name so a
// build without it still compiles and says can: false (as Relay's GoWgForwarder does).
class RelayWg private constructor(c: Class<*>) {
    private val startM: Method = c.getMethod("startEndpoint", String::class.java)
    private val stopM: Method = c.getMethod("stopEndpoint")
    private val dnsM: Method? = runCatching { c.getMethod("setTunnelDNS", String::class.java, String::class.java) }.getOrNull()
    private val addM: Method? = runCatching { c.getMethod("addPeer", String::class.java, String::class.java) }.getOrNull()
    private val removeM: Method? = runCatching { c.getMethod("removePeer", String::class.java) }.getOrNull()
    private val clientM: Method? = runCatching { c.getMethod("startClient", java.lang.Long.TYPE, String::class.java) }.getOrNull()
    private val clientStopM: Method? = runCatching { c.getMethod("stopClient") }.getOrNull()
    private val clientStatsM: Method? = runCatching { c.getMethod("clientStats") }.getOrNull()

    // null when it started, else why not.
    fun start(ipc: String): String? = try { startM.invoke(null, ipc); null } catch (e: Throwable) { (e.cause ?: e).message ?: "The tunnel didn’t start" }
    fun stop() { runCatching { stopM.invoke(null) } }
    fun setDns(server: String) { runCatching { dnsM?.invoke(null, server, "") } }
    // Another peer on the running endpoint (hex key, its allowed IPs): null when added, else why not.
    fun addPeer(hexKey: String, allowed: String): String? = call(addM, hexKey, allowed)
    fun removePeer(hexKey: String) { call(removeM, hexKey) }

    // The client (native/relaywg/tdclient_linux.go, PeerTun.kt) is in this library: checked before
    // a TUN is established for it.
    val canClient: Boolean get() = clientM != null && clientStopM != null

    // The client on a VpnService's TUN. Its descriptor is detached and handed over: once the call
    // reached the library (it returned, or threw from inside: InvocationTargetException) the
    // library closes it, on success and on failure; when the call never got there (reflection
    // refused it), it's closed here. Exactly one closer either way. Null when it started, else why not.
    fun startClient(pfd: android.os.ParcelFileDescriptor, ipc: String): String? {
        val m = clientM ?: run { runCatching { pfd.close() }; return "This build’s tunnel library is too old" }
        val fd = pfd.detachFd()
        return try { m.invoke(null, fd.toLong(), ipc); null }
        catch (e: java.lang.reflect.InvocationTargetException) { e.cause?.message ?: "The tunnel didn’t start" }
        catch (e: Throwable) { runCatching { android.os.ParcelFileDescriptor.adoptFd(fd).close() }; e.message ?: "The tunnel didn’t start" }
    }
    fun stopClient() { call(clientStopM) }
    // rx, tx, last handshake (seconds) of the client's peer.
    fun clientStats(): LongArray = PhoneTunConfig.parseStats(runCatching { clientStatsM?.invoke(null) as? String }.getOrNull())

    private fun call(m: Method?, vararg a: Any): String? = if (m == null) "This build’s tunnel library is too old" else
        try { m.invoke(null, *a); null } catch (e: Throwable) { (e.cause ?: e).message ?: "The tunnel didn’t start" }

    companion object {
        private const val NAME = "relaywg.Relaywg"
        // In this build at all (not loaded: its native library is only loaded once a computer asks).
        val available: Boolean by lazy { runCatching { Class.forName(NAME, false, RelayWg::class.java.classLoader) }.isSuccess }
        private val inst: RelayWg? by lazy { runCatching { RelayWg(Class.forName(NAME)) }.getOrNull() }
        fun get(): RelayWg? = inst
    }
}
