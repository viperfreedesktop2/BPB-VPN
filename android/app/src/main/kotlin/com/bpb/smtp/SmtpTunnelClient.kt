package com.bpb.smtp

import android.util.Base64
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * SMTP-tunnel client speaking the v1.3 binary protocol:
 *
 *   220 greeting -> EHLO -> STARTTLS -> TLS -> EHLO -> AUTH PLAIN <token>
 *   -> BINARY -> 299 -> binary frames
 *
 * Frame format: type(1) + channelId(2 BE) + payloadLen(2 BE) + payload.
 * Types: DATA=1, CONNECT=2, CONNECT_OK=3, CONNECT_FAIL=4, CLOSE=5.
 * CONNECT payload: hostLen(1) + host + port(2 BE).
 *
 * The transport is a WebSocket to the Cloudflare Worker, which relays
 * raw TCP to the VPS server.
 */
class SmtpTunnelClient(
    private val workerUrl: String,
    private val workerKey: String,
    private val serverHost: String,
    private val serverPort: Int,
    private val username: String,
    private val secret: String,
    private val caCertBytes: ByteArray
) {
    companion object {
        const val FRAME_DATA = 0x01
        const val FRAME_CONNECT = 0x02
        const val FRAME_CONNECT_OK = 0x03
        const val FRAME_CONNECT_FAIL = 0x04
        const val FRAME_CLOSE = 0x05
        private const val HEADER_SIZE = 5
        private const val CHUNK = 32768
    }

    class Channel(val id: Int, val out: OutputStream) {
        @Volatile var open = true
    }

    @Volatile var connected = false
        private set

    private var transport: WsTransport? = null
    private var tls: TlsStream? = null
    private var tlsIn: InputStream? = null
    private var tlsOut: OutputStream? = null

    private val channels = ConcurrentHashMap<Int, Channel>()
    private val connectLatches = ConcurrentHashMap<Int, CountDownLatch>()
    private val connectResults = ConcurrentHashMap<Int, Boolean>()
    private val nextChannelId = AtomicInteger(1)
    private val writeLock = Any()

    var onDisconnected: (() -> Unit)? = null

    fun connect() {
        val wsUrl = buildWsUrl()
        SmtpLog.log("Connecting to Worker...")
        val t = WsTransport.connect(wsUrl)
        transport = t

        // --- Plaintext SMTP phase over the WS stream ---
        val plainIn = BufferedInputStream(t.input)
        val greeting = readLine(plainIn) ?: throw IOException("No SMTP greeting")
        if (!greeting.startsWith("220")) throw IOException("Bad greeting: $greeting")

        sendLine(t, "EHLO tunnel-client.local")
        expect250(plainIn)

        sendLine(t, "STARTTLS")
        val starttls = readLine(plainIn) ?: throw IOException("No STARTTLS reply")
        if (!starttls.startsWith("220")) throw IOException("STARTTLS refused: $starttls")

        // --- TLS upgrade on the same stream ---
        SmtpLog.log("STARTTLS ok, starting TLS...")
        val tlsStream = TlsStream(t, serverHost, caCertBytes)
        tlsStream.handshake()
        tls = tlsStream
        tlsIn = tlsStream.input
        tlsOut = tlsStream.output
        SmtpLog.log("TLS established")

        val secureIn = BufferedInputStream(tlsStream.input)
        sendLineSecure("EHLO tunnel-client.local")
        expect250(secureIn)

        val token = authToken(username, secret)
        sendLineSecure("AUTH PLAIN $token")
        val auth = readLine(secureIn) ?: throw IOException("No AUTH reply")
        if (!auth.startsWith("235")) throw IOException("Auth failed: $auth")

        sendLineSecure("BINARY")
        val bin = readLine(secureIn) ?: throw IOException("No BINARY reply")
        if (!bin.startsWith("299")) throw IOException("Binary mode refused: $bin")

        // The buffered reader may hold bytes past the last line; hand its
        // remaining content to the frame reader by wrapping it.
        tlsIn = secureIn
        connected = true
        SmtpLog.log("Connected - binary mode active")

        Thread({ receiverLoop() }, "tunnel-receiver").apply { isDaemon = true }.start()
    }

    private fun buildWsUrl(): String {
        var base = workerUrl.trim().trimEnd('/')
        base = when {
            base.startsWith("https://") -> "wss://" + base.removePrefix("https://")
            base.startsWith("http://") -> "ws://" + base.removePrefix("http://")
            base.startsWith("wss://") || base.startsWith("ws://") -> base
            else -> "wss://$base"
        }
        val sb = StringBuilder(base)
        sb.append("/?host=").append(java.net.URLEncoder.encode(serverHost, "UTF-8"))
        sb.append("&port=").append(serverPort)
        if (workerKey.isNotEmpty()) {
            sb.append("&key=").append(java.net.URLEncoder.encode(workerKey, "UTF-8"))
        }
        return sb.toString()
    }

    // ---------- SMTP helpers ----------

    private fun sendLine(t: WsTransport, line: String) {
        t.write("$line\r\n".toByteArray(Charsets.UTF_8))
    }

    private fun sendLineSecure(line: String) {
        val out = tlsOut ?: throw IOException("TLS not ready")
        synchronized(writeLock) {
            out.write("$line\r\n".toByteArray(Charsets.UTF_8))
            out.flush()
        }
    }

    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString().trim()
            if (c == '\n'.code) return sb.toString().trim()
            if (c != '\r'.code) sb.append(c.toChar())
            if (sb.length > 8192) throw IOException("SMTP line too long")
        }
    }

    private fun expect250(input: InputStream) {
        while (true) {
            val line = readLine(input) ?: throw IOException("Connection closed waiting for 250")
            when {
                line.startsWith("250 ") -> return
                line.startsWith("250-") -> continue
                else -> throw IOException("Expected 250, got: $line")
            }
        }
    }

    private fun authToken(username: String, secret: String): String {
        val timestamp = System.currentTimeMillis() / 1000
        val message = "smtp-tunnel-auth:$username:$timestamp".toByteArray(Charsets.UTF_8)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        val digest = mac.doFinal(message)
        val macB64 = Base64.encodeToString(digest, Base64.NO_WRAP)
        val inner = "$username:$timestamp:$macB64"
        return Base64.encodeToString(inner.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
    }

    // ---------- Binary framing ----------

    private fun sendFrame(type: Int, channelId: Int, payload: ByteArray = ByteArray(0)) {
        val out = tlsOut ?: throw IOException("Not connected")
        val header = ByteBuffer.allocate(HEADER_SIZE)
        header.put(type.toByte())
        header.putShort(channelId.toShort())
        header.putShort(payload.size.toShort())
        synchronized(writeLock) {
            out.write(header.array())
            if (payload.isNotEmpty()) out.write(payload)
            out.flush()
        }
    }

    /** Opens a channel to host:port through the tunnel. Blocks until reply/timeout. */
    fun openChannel(host: String, port: Int, out: OutputStream): Channel? {
        if (!connected) return null
        val id = nextChannelId.getAndIncrement()
        if (id > 0xFFFF) return null

        val latch = CountDownLatch(1)
        connectLatches[id] = latch
        connectResults[id] = false

        val hostBytes = host.toByteArray(Charsets.UTF_8)
        val payload = ByteBuffer.allocate(1 + hostBytes.size + 2)
        payload.put(hostBytes.size.toByte())
        payload.put(hostBytes)
        payload.putShort(port.toShort())

        try {
            sendFrame(FRAME_CONNECT, id, payload.array())
        } catch (_: Exception) {
            connectLatches.remove(id)
            return null
        }

        val ok = try {
            latch.await(30, TimeUnit.SECONDS) && (connectResults[id] == true)
        } catch (_: InterruptedException) {
            false
        }
        connectLatches.remove(id)
        connectResults.remove(id)
        if (!ok) return null

        val channel = Channel(id, out)
        channels[id] = channel
        return channel
    }

    fun sendData(channel: Channel, data: ByteArray, offset: Int, length: Int) {
        var sent = 0
        while (sent < length) {
            val n = minOf(CHUNK, length - sent)
            val payload = data.copyOfRange(offset + sent, offset + sent + n)
            sendFrame(FRAME_DATA, channel.id, payload)
            sent += n
        }
    }

    fun closeChannel(channel: Channel) {
        channel.open = false
        channels.remove(channel.id)
        try { sendFrame(FRAME_CLOSE, channel.id) } catch (_: Exception) {}
        try { channel.out.close() } catch (_: Exception) {}
    }

    private fun receiverLoop() {
        val input = tlsIn ?: return
        val header = ByteArray(HEADER_SIZE)
        try {
            while (connected) {
                if (!readFully(input, header, HEADER_SIZE)) break
                val type = header[0].toInt() and 0xFF
                val channelId = ((header[1].toInt() and 0xFF) shl 8) or (header[2].toInt() and 0xFF)
                val len = ((header[3].toInt() and 0xFF) shl 8) or (header[4].toInt() and 0xFF)
                val payload = ByteArray(len)
                if (len > 0 && !readFully(input, payload, len)) break
                handleFrame(type, channelId, payload)
            }
        } catch (_: Exception) {
            // fall through to disconnect
        }
        val wasConnected = connected
        connected = false
        if (wasConnected) {
            SmtpLog.log("Tunnel connection lost")
            onDisconnected?.invoke()
        }
    }

    private fun readFully(input: InputStream, buf: ByteArray, len: Int): Boolean {
        var read = 0
        while (read < len) {
            val n = input.read(buf, read, len - read)
            if (n < 0) return false
            read += n
        }
        return true
    }

    private fun handleFrame(type: Int, channelId: Int, payload: ByteArray) {
        when (type) {
            FRAME_CONNECT_OK -> {
                connectResults[channelId] = true
                connectLatches[channelId]?.countDown()
            }
            FRAME_CONNECT_FAIL -> {
                connectResults[channelId] = false
                connectLatches[channelId]?.countDown()
            }
            FRAME_DATA -> {
                val channel = channels[channelId]
                if (channel != null && channel.open) {
                    try {
                        synchronized(channel.out) {
                            channel.out.write(payload)
                            channel.out.flush()
                        }
                    } catch (_: Exception) {
                        closeChannel(channel)
                    }
                }
            }
            FRAME_CLOSE -> {
                val channel = channels.remove(channelId)
                if (channel != null) {
                    channel.open = false
                    try { channel.out.close() } catch (_: Exception) {}
                }
            }
        }
    }

    fun disconnect() {
        connected = false
        for (channel in channels.values) {
            channel.open = false
            try { channel.out.close() } catch (_: Exception) {}
        }
        channels.clear()
        try { tls?.close() } catch (_: Exception) {}
        try { transport?.close() } catch (_: Exception) {}
    }
}
