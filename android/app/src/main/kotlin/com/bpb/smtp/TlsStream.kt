package com.bpb.smtp

import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

/**
 * TLS (SSLEngine) layered over the WebSocket byte stream.
 * Used for the STARTTLS upgrade: plaintext SMTP runs over the WS stream
 * first, then this class takes over the same stream for TLS.
 */
class TlsStream(
    private val transport: WsTransport,
    private val hostname: String,
    caCertBytes: ByteArray
) {
    private val engine: SSLEngine
    private val appQueue = LinkedBlockingQueue<ByteArray>()
    @Volatile private var closed = false

    private val packetSize: Int
    private val appSize: Int

    init {
        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(caCertBytes))
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null, null)
        ks.setCertificateEntry("ca", cert)
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(ks)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, tmf.trustManagers, null)
        engine = ctx.createSSLEngine(hostname, 587)
        engine.useClientMode = true
        val params: SSLParameters = engine.sslParameters
        params.serverNames = listOf(SNIHostName(hostname))
        engine.sslParameters = params
        packetSize = engine.session.packetBufferSize
        appSize = engine.session.applicationBufferSize
    }

    /** Runs the TLS handshake, then starts the reader thread. */
    fun handshake() {
        engine.beginHandshake()
        val netIn = ByteBuffer.allocate(packetSize * 2)
        val netOut = ByteBuffer.allocate(packetSize)
        val appIn = ByteBuffer.allocate(appSize)
        val empty = ByteBuffer.allocate(0)
        val raw = transport.input

        var done = false
        while (!done) {
            when (engine.handshakeStatus) {
                SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                    netOut.clear()
                    val r = engine.wrap(empty, netOut)
                    netOut.flip()
                    if (netOut.hasRemaining()) {
                        val bytes = ByteArray(netOut.remaining())
                        netOut.get(bytes)
                        transport.write(bytes)
                    }
                    if (r.status == SSLEngineResult.Status.CLOSED) {
                        throw IOException("TLS closed during handshake")
                    }
                }
                SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                    // Try unwrapping what is already buffered first; only
                    // read from the wire when no progress can be made.
                    netIn.flip()
                    appIn.clear()
                    val r = engine.unwrap(netIn, appIn)
                    netIn.compact()
                    if (r.status == SSLEngineResult.Status.CLOSED) {
                        throw IOException("TLS closed during handshake")
                    }
                    if (r.bytesConsumed() == 0 && r.bytesProduced() == 0) {
                        val tmp = ByteArray(8192)
                        val n = raw.read(tmp)
                        if (n < 0) throw IOException("Connection closed during TLS handshake")
                        netIn.put(tmp, 0, n)
                    }
                }
                SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                    var task = engine.delegatedTask
                    while (task != null) {
                        task.run()
                        task = engine.delegatedTask
                    }
                }
                SSLEngineResult.HandshakeStatus.FINISHED,
                SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING -> done = true
                else -> throw IOException("Unexpected TLS handshake state")
            }
        }

        // Hostname verification against the server certificate
        val session = engine.session
        val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
        if (!verifier.verify(hostname, session)) {
            throw IOException("TLS hostname verification failed for $hostname")
        }

        // Any leftover plaintext bytes in netIn belong to the app stream
        startReader(netIn)
    }

    private fun startReader(initialNetIn: ByteBuffer) {
        Thread({
            val netIn = ByteBuffer.allocate(packetSize * 2)
            // initialNetIn is in write mode after compact()
            initialNetIn.flip()
            netIn.put(initialNetIn)
            val appIn = ByteBuffer.allocate(appSize)
            val raw = transport.input
            try {
                while (!closed) {
                    netIn.flip()
                    appIn.clear()
                    val r = engine.unwrap(netIn, appIn)
                    netIn.compact()
                    appIn.flip()
                    if (appIn.hasRemaining()) {
                        val bytes = ByteArray(appIn.remaining())
                        appIn.get(bytes)
                        appQueue.offer(bytes)
                    }
                    if (r.status == SSLEngineResult.Status.CLOSED) break
                    if (r.bytesConsumed() == 0 && r.bytesProduced() == 0) {
                        val tmp = ByteArray(8192)
                        val n = raw.read(tmp)
                        if (n < 0) break
                        netIn.put(tmp, 0, n)
                    }
                }
            } catch (_: Exception) {
                // stream ended
            } finally {
                closed = true
                appQueue.offer(POISON)
            }
        }, "tls-reader").apply { isDaemon = true }.start()
    }

    val input: InputStream = object : InputStream() {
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
                if (closed && appQueue.isEmpty()) return -1
                val chunk = appQueue.poll(120, TimeUnit.SECONDS) ?: return -1
                if (chunk === POISON) return -1
                if (chunk.isEmpty()) continue
                current = chunk
                pos = 0
            }
        }
    }

    val output: OutputStream = object : OutputStream() {
        private val lock = Any()

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            synchronized(lock) {
                val appOut = ByteBuffer.wrap(b, off, len)
                val netOut = ByteBuffer.allocate(packetSize)
                while (appOut.hasRemaining()) {
                    netOut.clear()
                    val r = engine.wrap(appOut, netOut)
                    netOut.flip()
                    if (netOut.hasRemaining()) {
                        val bytes = ByteArray(netOut.remaining())
                        netOut.get(bytes)
                        transport.write(bytes)
                    }
                    if (r.status == SSLEngineResult.Status.CLOSED) {
                        throw IOException("TLS closed")
                    }
                }
            }
        }
    }

    fun close() {
        closed = true
        try { engine.closeOutbound() } catch (_: Exception) {}
        appQueue.offer(POISON)
    }

    companion object {
        private val POISON = ByteArray(0)
    }
}
