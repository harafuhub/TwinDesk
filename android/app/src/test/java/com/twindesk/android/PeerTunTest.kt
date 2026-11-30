// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// PeerTun.kt: the client's settings from the other phone's phonetun.state.
package com.twindesk.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PeerTunTest {
    private val b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private val hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    private val priv = "bb".repeat(32)
    private val on = PeerTunConfig.Theirs(state = "on", port = 51820, key = b64, addrs = listOf("192.168.43.1"), address = "10.13.37.3/32", dns = "10.13.37.1", mtu = 1420)

    @Test
    fun nothingUntilTheEndpointIsOn() {
        assertNull(PeerTunConfig.client(priv, on.copy(state = "starting"), "192.168.1.5"))
        assertNull(PeerTunConfig.client(priv, on.copy(port = 0), "192.168.1.5"))
        assertNull(PeerTunConfig.client(priv, on.copy(key = "nope"), "192.168.1.5"))
        assertNull(PeerTunConfig.client(priv, on.copy(addrs = emptyList()), "fe80::1"))
    }

    @Test
    fun clientFromTheirState() {
        val c = PeerTunConfig.client(priv, on, "::ffff:192.168.1.5")!!
        assertEquals("10.13.37.3", c.address)
        assertEquals(32, c.prefix)
        assertEquals("10.13.37.1", c.dns)
        assertEquals(1420, c.mtu)
        assertEquals("192.168.1.5:51820", c.endpoint)
        assertEquals(listOf("private_key=$priv", "replace_peers=true", "public_key=$hex", "endpoint=192.168.1.5:51820",
            "persistent_keepalive_interval=25", "replace_allowed_ips=true", "allowed_ip=0.0.0.0/0"), c.ipc.trim().lines())
    }

    @Test
    fun fallbacks() {
        val c = PeerTunConfig.client(priv, on.copy(address = "x", dns = "", mtu = 9000), null)!!
        assertEquals("192.168.43.1:51820", c.endpoint) // its own addresses when the session's isn't IPv4
        assertEquals("10.13.37.3", c.address)
        assertEquals("10.13.37.1", c.dns)
        assertEquals(1420, c.mtu)
        assertNull(PeerTunConfig.address("10.13.37.3"))
        assertNull(PeerTunConfig.address("fd13:37::3/128"))
    }
}
