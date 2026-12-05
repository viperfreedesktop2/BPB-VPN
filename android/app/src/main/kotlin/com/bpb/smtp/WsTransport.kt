package com.bpb.smtp

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.IOException
import java.io.InputStream
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * WebSocket connection to the Cloudflare Worker, exposed as a plain
 * byte stream: inbound binary messages become readable bytes,
 * writes are sent as binary messages.
 */
class WsTransport private constructor(private val ws: WebSocket) {

    private val queue = LinkedBlockingQueue<ByteArray>()
    @Volatile private var closed = false
    @Volatile private var failure: Throwable? = null

    val input: InputStream = WsInputStream()

    fun write(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size) {
        if (closed) throw IOException("WebSocket closed")
        val slice = if (offset == 0 && length == bytes.size) bytes
            else bytes.copyOfRange(offset, offset + length)
        if (!ws.send(slice.toByteString())) {
            throw IOException("WebSocket send failed (queue full or closed)")
        }
    }

    fun close() {
        closed = true
        try { ws.close(1000, "bye") } catch (_: Exception) {}
        queue.offer(POISON)
    }

    private inner class WsInputStream : InputStream() {
        private var current: ByteArray? = null
        private var pos = 0

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n < 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (true) {
                val cur = current
                if (cur != null && pos < cur.size) {
                    val n = minOf(len, cur.size - pos)
                    System.arraycopy(cur, pos, b, off, n)
                    pos += n
                    if (pos >= cur.size) { current = null; pos = 0 }
                    return n
                }
                if (closed && queue.isEmpty()) return -1
                val chunk = queue.poll(60, TimeUnit.SECONDS)
                    ?: throw SocketTimeoutException("No data from Worker for 60s")
                if (chunk === POISON) return -1
                if (chunk.isEmpty()) continue
                current = chunk
                pos = 0
            }
        }

        override fun close() { this@WsTransport.close() }
    }

    companion object {
        private val POISON = ByteArray(0)

        fun connect(url: String, timeoutSec: Long = 30): WsTransport {
            val client = OkHttpClient.Builder()
                .dns(DohDns)
                .connectTimeout(timeoutSec, TimeUnit.SECONDS)
                .readTimeout(0, TimeUnit.MILLISECONDS) // streaming
                .pingInterval(30, TimeUnit.SECONDS)
                .build()

            val openLatch = CountDownLatch(1)
            var transportRef: WsTransport? = null
            var openError: Throwable? = null

            val request = Request.Builder().url(url).build()
            val ws = client.newWebSocket(request, object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    openLatch.countDown()
                }

                override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                    transportRef?.queue?.offer(bytes.toByteArray())
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    transportRef?.queue?.offer(text.toByteArray(Charsets.UTF_8))
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    transportRef?.let { it.closed = true; it.queue.offer(POISON) }
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    transportRef?.let { it.closed = true; it.queue.offer(POISON) }
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    openError = t
                    transportRef?.let {
                        it.failure = t
                        it.closed = true
                        it.queue.offer(POISON)
                    }
                    openLatch.countDown()
                }
            })

            val transport = WsTransport(ws)
            transportRef = transport

            if (!openLatch.await(timeoutSec, TimeUnit.SECONDS)) {
                transport.close()
                throw IOException("WebSocket connect timed out")
            }
            openError?.let {
                transport.close()
                throw IOException("WebSocket connect failed: ${it.message}", it)
            }
            return transport
        }
    }
}
