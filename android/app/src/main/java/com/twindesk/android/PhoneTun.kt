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
    @Volatile var state = "off"; private set // off | starting | on | error
    @Volatile private var why = ""
    @Volatile private var port = 0
    @Volatile private var myKey = "" // this phone's public key (base64) while it's on
    @Volatile private var dns = ""
    @Volatile private var gen = 0 // which ask is the latest (a start on core.bg checks it)
    private var lastSent = ""
    private val lock = Any()

    override fun onWelcome(host: Host) {
        stop()
        lastSent = ""
        tell()
    }

    override fun onClosed() {
        stop()
        lastSent = ""
    }

    override fun onMessage(t: String, m: JSONObject): Boolean {
        if (t != Proto.T.PHONETUN) return false
        val key = PhoneTunConfig.pcKey(m.optBoolean("on"), m.str("key", 64))
        val g = synchronized(lock) { ++gen }
        if (key == null) { stop(); tell(); core.changed(); return true }
        set("starting", "")
        core.bg.execute { start(g, key) }
        return true
    }

    private fun start(g: Int, pcKey: String) {
        synchronized(lock) {
            if (g != gen) return
            stopLocked()
            val lib = RelayWg.get()
            if (lib == null) { set("error", "This build has no tunnel library (relaywg)"); return }
            val pair = try { com.wireguard.crypto.KeyPair() } catch (e: Throwable) { set("error", "No WireGuard keys: ${e.message}"); return }
            var err = ""
            for (p in PhoneTunConfig.PORTS) {
                val cfg = PhoneTunConfig.serverIpc(pair.privateKey.toHex(), p, PhoneTunConfig.toHex(pcKey))
                err = lib.start(cfg) ?: run { port = p; "" }
                if (err.isEmpty()) break
            }
            if (port == 0) { set("error", err.ifEmpty { "The tunnel didn’t start" }); return }
            dns = phoneDns()
            lib.setDns(dns)
            myKey = pair.publicKey.toBase64()
            set("on", "")
        }
    }

    private fun stop() = synchronized(lock) { stopLocked() }

    private fun stopLocked() {
        if (RelayWg.available && (port != 0 || state != "off")) RelayWg.get()?.stop()
        port = 0
        myKey = "" // the private key was only ever in the endpoint (and the KeyPair, now unreachable)
        dns = ""
        state = "off"
        why = ""
    }

    private fun set(s: String, w: String) {
        state = s
        why = w
        if (s == "error" && RelayWg.available) RelayWg.get()?.stop()
        tell()
        core.changed()
    }

    fun tell() {
        if (!core.link.connected) return
        val st = state
        val on = st == "on"
        val m = msg(Proto.T.PHONETUN_STATE, "can" to RelayWg.available, "state" to st, "why" to why,
            "port" to (if (on) port else 0), "key" to (if (on) myKey else ""), "addrs" to JSONArray(addrs()), "vpn" to vpnUp(),
            "address" to PhoneTunConfig.CLIENT_ADDRESS, "dns" to PhoneTunConfig.SERVER_ADDRESS, "mtu" to PhoneTunConfig.MTU)
        val key = m.toString()
        if (key == lastSent) return
        lastSent = key
        core.send(m)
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
    const val MTU = 1420
    const val FALLBACK_DNS = "1.1.1.1"
    val PORTS = (51820..51829).toList()
    private val B64_KEY = Regex("^[A-Za-z0-9+/]{43}=$")

    // The computer's public key from phonetun {on, key}: null for off or a key that isn't one.
    fun pcKey(on: Boolean, key: String): String? = if (on && B64_KEY.matches(key) && runCatching { toHex(key) }.isSuccess) key else null

    // wireguard-go's IPC (what relaywg.Start takes): hex keys, interface first, then the one peer.
    fun serverIpc(privateHex: String, port: Int, peerHex: String): String =
        "private_key=$privateHex\nlisten_port=$port\npublic_key=$peerHex\nallowed_ip=${CLIENT_ADDRESS}\n"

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

    // null when it started, else why not.
    fun start(ipc: String): String? = try { startM.invoke(null, ipc); null } catch (e: Throwable) { (e.cause ?: e).message ?: "The tunnel didn’t start" }
    fun stop() { runCatching { stopM.invoke(null) } }
    fun setDns(server: String) { runCatching { dnsM?.invoke(null, server, "") } }

    companion object {
        private const val NAME = "relaywg.Relaywg"
        // In this build at all (not loaded: its native library is only loaded once a computer asks).
        val available: Boolean by lazy { runCatching { Class.forName(NAME, false, RelayWg::class.java.classLoader) }.isSuccess }
        private val inst: RelayWg? by lazy { runCatching { RelayWg(Class.forName(NAME)) }.getOrNull() }
        fun get(): RelayWg? = inst
    }
}
