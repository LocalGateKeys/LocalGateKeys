package app.localgatekeys.android.sync

import app.localgatekeys.core.lan.LanEndpoint
import app.localgatekeys.core.lan.LanTransport
import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.atomic.AtomicLong
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * t-android-13: the dialer's deadlines read an injected monotonic clock, so a deadline is reached by moving that clock
 * instead of waiting for it. No assertion here depends on how fast the machine runs; the JUnit timeouts only stop a
 * hang (a deadline read from the real clock would wait a full minute).
 */
class SocketLanClockTest {
    private val closeables = Collections.synchronizedList(ArrayList<Closeable>())

    @After fun tearDown() {
        closeables.forEach { runCatching { it.close() } }
    }

    /** A loopback listener; each connection runs [handle] on its own thread. */
    private fun peer(handle: (Socket) -> Unit): LanEndpoint {
        val server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        closeables.add(server)
        Thread {
            while (!server.isClosed) {
                val s = try { server.accept() } catch (_: Exception) { break }
                closeables.add(s)
                Thread { runCatching { s.use(handle) } }.apply { isDaemon = true }.start()
            }
        }.apply { isDaemon = true }.start()
        return LanEndpoint("127.0.0.1", server.localPort)
    }

    /** Keeps the connection open, sending nothing, until the client closes it. */
    private val silent: (Socket) -> Unit = { s -> runCatching { while (s.getInputStream().read() >= 0) Unit } }

    private val clock = AtomicLong(0L)

    private fun dialer(timeoutMs: Int, enrollReplyMs: Int = timeoutMs, nanoTime: () -> Long = { clock.get() }) =
        ChannelLanDialer(timeoutMs, enrollReplyMs, { _, _ -> }, nanoTime) { e -> InetSocketAddress(InetAddress.getByName(e.host), e.port) }

    private fun ms(v: Long) = v * 1_000_000L

    private fun timedOut(block: () -> Unit): LanSocketException {
        try {
            block()
        } catch (e: LanSocketException) {
            return e
        }
        throw AssertionError("expected a timeout")
    }

    @Test(timeout = 30_000) fun a_read_fails_once_the_injected_clock_passes_the_connection_deadline() {
        val socket = dialer(timeoutMs = 60_000).dial(peer(silent))
        clock.set(ms(60_001))
        val e = timedOut { socket.receiveFrame() }
        assertEquals(LanFailure.TIMED_OUT, e.kind)
        assertEquals("read timed out", e.message)
    }

    @Test(timeout = 30_000) fun one_deadline_covers_every_step_of_a_connection() {
        // The peer answers one frame, then trickles the next one a byte at a time: each wait makes progress, so only
        // the connection's one deadline can end it. Every clock read moves virtual time on by 100 ms.
        val endpoint = peer { s ->
            val out = s.getOutputStream()
            out.write(LanTransport.encodeFrame("first".toByteArray())); out.flush()
            out.write(byteArrayOf(0, 0, 0, 100)); out.flush()
            repeat(1_000) {
                Thread.sleep(5)
                out.write(1); out.flush()
            }
        }
        val reads = AtomicLong(0)
        val socket = dialer(timeoutMs = 1_000) { ms(100) * reads.incrementAndGet() }.dial(endpoint)
        assertArrayEquals("first".toByteArray(), LanTransport.decodeFrame(socket.receiveFrame()))
        val e = timedOut { socket.receiveFrame() }
        assertEquals(LanFailure.TIMED_OUT, e.kind)
        // The connection's deadline (1 s of virtual time) ended it, after a bounded number of clock reads.
        assertTrue("clock read ${reads.get()} times", reads.get() in 11L..30L)
    }

    @Test(timeout = 30_000) fun an_enrollment_dial_gets_the_reply_time_from_the_injected_clock() {
        val endpoint = peer(silent)
        val d = dialer(timeoutMs = 1_000, enrollReplyMs = 75_000)
        // Sync dial: past its 1 s deadline at once.
        val sync = d.dial(endpoint)
        clock.set(ms(1_001))
        assertEquals(LanFailure.TIMED_OUT, timedOut { sync.receiveFrame() }.kind)
        // Enrollment dial made at +10 s: its deadline is then + 75 s (the next test reads a reply inside that time).
        clock.set(ms(10_000))
        val enroll = d.dial(endpoint, forEnrollment = true)
        clock.set(ms(10_000 + 75_001))
        assertEquals(LanFailure.TIMED_OUT, timedOut { enroll.receiveFrame() }.kind)
    }

    @Test(timeout = 30_000) fun an_enrollment_reply_inside_its_time_is_read() {
        val endpoint = peer { s ->
            val input = s.getInputStream()
            val header = ByteArray(4).also { java.io.DataInputStream(input).readFully(it) }
            java.io.DataInputStream(input).readFully(ByteArray(header[3].toInt()))
            s.getOutputStream().apply { write(LanTransport.encodeFrame("reply".toByteArray())); flush() }
            runCatching { while (input.read() >= 0) Unit }
        }
        val d = dialer(timeoutMs = 1_000, enrollReplyMs = 75_000)
        val socket = d.dial(endpoint, forEnrollment = true)
        // Well past a sync connection's deadline, still inside the enrollment reply time.
        clock.set(ms(74_000))
        socket.send(LanTransport.encodeFrame("hi".toByteArray()))
        assertArrayEquals("reply".toByteArray(), LanTransport.decodeFrame(socket.receiveFrame()))
    }

    @Test fun the_app_reads_the_system_monotonic_clock() {
        // The public constructor keeps System.nanoTime: a 5 s deadline is not reached at once.
        val socket = ChannelLanDialer(timeoutMs = 5_000).dial(peer { s ->
            s.getOutputStream().apply { write(LanTransport.encodeFrame("x".toByteArray())); flush() }
            silent(s)
        })
        assertArrayEquals("x".toByteArray(), LanTransport.decodeFrame(socket.receiveFrame()))
        socket.close()
    }
}
