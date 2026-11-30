// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// PhoneTun.kt: the computer's key from phonetun, the endpoint's IPC, the resolver it answers from.
package com.twindesk.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PhoneTunTest {
    // 32 bytes 0x00..0x1f in base64 and hex.
    private val b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private val hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

    @Test
    fun pcKeyOnlyForOnWithAKey() {
        assertEquals(b64, PhoneTunConfig.pcKey(true, b64))
        assertNull(PhoneTunConfig.pcKey(false, b64))
        assertNull(PhoneTunConfig.pcKey(true, ""))
        assertNull(PhoneTunConfig.pcKey(true, "AAEC")) // too short
        assertNull(PhoneTunConfig.pcKey(true, b64.dropLast(1) + "x")) // not base64's end
        assertNull(PhoneTunConfig.pcKey(true, hex))
    }

    @Test
    fun hexAsWireguardGoWantsIt() {
        assertEquals(hex, PhoneTunConfig.toHex(b64))
    }

    @Test
    fun serverIpcHasTheInterfaceThenThePeer() {
        val ipc = PhoneTunConfig.serverIpc("aa".repeat(32), 51821, hex)
        assertEquals(listOf("private_key=${"aa".repeat(32)}", "listen_port=51821", "public_key=$hex", "allowed_ip=10.13.37.2/32"), ipc.trim().lines())
    }

    @Test
    fun dnsVpnFirstThenActiveThenFallback() {
        assertEquals("100.64.0.2", PhoneTunConfig.pickDns(listOf(listOf("100.64.0.2"), listOf("192.168.1.1"))))
        assertEquals("192.168.1.1", PhoneTunConfig.pickDns(listOf(emptyList(), listOf("192.168.1.1"))))
        assertEquals("1.1.1.1", PhoneTunConfig.pickDns(listOf(emptyList(), listOf("fe80::1"))))
        assertEquals("1.1.1.1", PhoneTunConfig.pickDns(emptyList()))
    }

    @Test
    fun bothPeersInOneEndpoint() {
        val ipc = PhoneTunConfig.serverIpc("aa".repeat(32), 51820, listOf(hex to PhoneTunConfig.address(PhoneTunConfig.PC), "cc".repeat(32) to PhoneTunConfig.address(PhoneTunConfig.PEER)))
        assertEquals(listOf("private_key=${"aa".repeat(32)}", "listen_port=51820", "public_key=$hex", "allowed_ip=10.13.37.2/32",
            "public_key=${"cc".repeat(32)}", "allowed_ip=10.13.37.3/32"), ipc.trim().lines())
    }

    @Test
    fun opsRemoveThenAdd() {
        val pc = "pc"; val peer = "peer"
        assertEquals(emptyList<PhoneTunConfig.Op>(), PhoneTunConfig.ops(mapOf(pc to "a"), mapOf(pc to "a")))
        assertEquals(listOf(PhoneTunConfig.Op(peer, "b", true)), PhoneTunConfig.ops(mapOf(pc to "a"), mapOf(pc to "a", peer to "b")))
        assertEquals(listOf(PhoneTunConfig.Op(pc, "a", false)), PhoneTunConfig.ops(mapOf(pc to "a", peer to "b"), mapOf(peer to "b")))
        assertEquals(listOf(PhoneTunConfig.Op(peer, "b", false), PhoneTunConfig.Op(peer, "c", true)), PhoneTunConfig.ops(mapOf(peer to "b"), mapOf(peer to "c")))
    }

    @Test
    fun clientStats() {
        assertEquals(listOf(10L, 20L, 1700000000L), PhoneTunConfig.parseStats("10 20 1700000000").toList())
        assertEquals(listOf(0L, 0L, 0L), PhoneTunConfig.parseStats(null).toList())
        assertEquals(listOf(0L, 0L, 0L), PhoneTunConfig.parseStats("x").toList())
    }
}
