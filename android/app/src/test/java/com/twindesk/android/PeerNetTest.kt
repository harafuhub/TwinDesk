// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// PeerNet.kt: TDN1's hello as PhoneNet.kt (and shared/phonenet.js) checks it, and the proxy's requests.
package com.twindesk.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class PeerNetTest {
    private val token = "00112233445566778899aabbccddeeff"
    private val nonce = "0123456789abcdef0123456789abcdef"

    @Test
    fun helloIsWhatTheRelayChecks() {
        val line = PeerNetProxy.hello(token, nonce, "example.com", 443)
        // The same HMAC as node's crypto.createHmac('sha256', token).update('c<nonce> example.com 443') (shared/phonenet.js).
        assertEquals("TDN1 $nonce example.com 443 63fff25f739dafa6641d99fc329c9cc12c67508d830005096bc23e77ea008d3e\n", line)
        val parts = line.trim().split(' ')
        assertEquals(5, parts.size)
        assertEquals(PhoneNet.hmac(token, "c${parts[1]} ${parts[2]} ${parts[3]}"), parts[4])
    }

    @Test
    fun readLineAndHead() {
        assertEquals("OK", PeerNetProxy.readLine(ByteArrayInputStream("OK\nrest".toByteArray()), 200))
        assertNull(PeerNetProxy.readLine(ByteArrayInputStream("OK".toByteArray()), 200))
        val ins = ByteArrayInputStream("CONNECT a.b:443 HTTP/1.1\r\nHost: a.b:443\r\n\r\nBODY".toByteArray())
        assertEquals("CONNECT a.b:443 HTTP/1.1\r\nHost: a.b:443", PeerNetProxy.readHead(ins))
        assertEquals('B'.code, ins.read()) // what follows the head stays for the pump
        assertNull(PeerNetProxy.readHead(ByteArrayInputStream("GET / HTTP/1.1\r\n".toByteArray())))
    }

    @Test
    fun connectRequests() {
        assertEquals(PeerNetProxy.Req.Connect("example.com", 443), PeerNetProxy.parseHead("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443"))
        assertEquals(PeerNetProxy.Req.Connect("2001:db8::1", 8443), PeerNetProxy.parseHead("CONNECT [2001:db8::1]:8443 HTTP/1.1"))
        assertEquals(PeerNetProxy.Req.Connect("100.64.0.7", 22), PeerNetProxy.parseHead("CONNECT 100.64.0.7:22 HTTP/1.1"))
        assertNull(PeerNetProxy.parseHead("CONNECT example.com HTTP/1.1"))
        assertNull(PeerNetProxy.parseHead("CONNECT example.com:70000 HTTP/1.1"))
        assertNull(PeerNetProxy.parseHead("CONNECT bad host:443 HTTP/1.1"))
    }

    @Test
    fun plainRequestsRewritten() {
        val r = PeerNetProxy.parseHead("GET http://example.com/a/b?x=1&y=2 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nAccept: */*")
        assertEquals(PeerNetProxy.Req.Plain("example.com", 80, "GET /a/b?x=1&y=2 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n"), r)
        val p = PeerNetProxy.parseHead("POST http://[::1]:8080 HTTP/1.0\r\nHost: [::1]:8080") as PeerNetProxy.Req.Plain
        assertEquals("::1", p.host)
        assertEquals(8080, p.port)
        assertEquals("POST / HTTP/1.0\r\nHost: [::1]:8080\r\nConnection: close\r\n\r\n", p.head)
        assertNull(PeerNetProxy.parseHead("GET https://example.com/ HTTP/1.1")) // HTTPS comes as CONNECT
        assertNull(PeerNetProxy.parseHead("GET /relative HTTP/1.1"))
        assertNull(PeerNetProxy.parseHead("garbage"))
    }

    private fun socks(vararg b: Int) = ByteArrayInputStream(ByteArray(b.size) { b[it].toByte() })

    @Test
    fun socksByNameIpv4Ipv6() {
        val out = ByteArrayOutputStream()
        val name = "example.com".toByteArray().map { it.toInt() }.toIntArray()
        assertEquals("example.com" to 443, PeerNetProxy.readSocks(socks(5, 1, 0, 5, 1, 0, 3, name.size, *name, 1, 187), out))
        assertArrayEquals(byteArrayOf(5, 0), out.toByteArray())
        assertEquals("10.0.0.2" to 80, PeerNetProxy.readSocks(socks(5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 2, 0, 80), ByteArrayOutputStream()))
        val v6 = intArrayOf(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
        assertEquals("2001:0db8:0000:0000:0000:0000:0000:0001" to 53, PeerNetProxy.readSocks(socks(5, 1, 0, 5, 1, 0, 4, *v6, 0, 53), ByteArrayOutputStream()))
    }

    @Test
    fun socksOnlyConnect() {
        val out = ByteArrayOutputStream()
        assertNull(PeerNetProxy.readSocks(socks(5, 1, 0, 5, 2, 0, 1, 10, 0, 0, 2, 0, 80), out)) // BIND
        assertArrayEquals(byteArrayOf(5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0), out.toByteArray())
        assertNull(PeerNetProxy.readSocks(socks(5, 1), ByteArrayOutputStream())) // cut short
    }
}
