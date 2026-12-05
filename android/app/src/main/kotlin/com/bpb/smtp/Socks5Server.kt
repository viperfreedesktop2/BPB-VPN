package com.bpb.smtp

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer

/**
 * Local SOCKS5 server (127.0.0.1). Each CONNECT becomes a tunnel channel.
 * UDP ASSOCIATE is supported for DNS only (port 53), relayed as
 * DNS-over-TCP through the tunnel; other UDP is dropped because the
 * tunnel protocol is TCP-only.
 */
class Socks5Server(
    private val port: Int,
    private val clientProvider: () -> SmtpTunnelClient?
) {
    @Volatile private var running = false
    private var serverSocket: ServerSocket? = null

    fun start() {
        running = true
        Thread({
            try {
                val ss = ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"))
                serverSocket = ss
                SmtpLog.log("SOCKS5 proxy on 127.0.0.1:$port")
                while (running) {
                    val socket = ss.accept()
                    Thread({ handleClient(socket) }, "socks-client").apply { isDaemon = true }.start()
                }
            } catch (e: Exception) {
                if (running) SmtpLog.log("SOCKS5 server error: ${e.message}")
            }
        }, "socks-server").apply { isDaemon = true }.start()
    }

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Exception) {}
    }

    private fun handleClient(socket: Socket) {
        var channel: SmtpTunnelClient.Channel? = null
        var udpSocket: DatagramSocket? = null
        try {
            socket.soTimeout = 30000
            val input = socket.getInputStream()
            val output = socket.getOutputStream()

            // Greeting: VER, NMETHODS, METHODS...
            val ver = input.read()
            if (ver != 0x05) return
            val nMethods = input.read()
            if (nMethods < 0) return
            readFully(input, ByteArray(nMethods), nMethods)
            output.write(byteArrayOf(0x05, 0x00))
            output.flush()

            // Request: VER, CMD, RSV, ATYP
            val head = ByteArray(4)
            if (!readFully(input, head, 4)) return
            val cmd = head[1].toInt() and 0xFF
            val atyp = head[3].toInt() and 0xFF

            val host: String = when (atyp) {
                0x01 -> {
                    val b = ByteArray(4); if (!readFully(input, b, 4)) return
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                0x03 -> {
                    val len = input.read(); if (len < 0) return
                    val b = ByteArray(len); if (!readFully(input, b, len)) return
                    String(b, Charsets.UTF_8)
                }
                0x04 -> {
                    val b = ByteArray(16); if (!readFully(input, b, 16)) return
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                else -> return
            }
            val portBytes = ByteArray(2)
            if (!readFully(input, portBytes, 2)) return
            val dstPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

            val tunnel = clientProvider()
            if (tunnel == null || !tunnel.connected) {
                reply(output, 0x01)
                return
            }

            when (cmd) {
                0x01 -> { // CONNECT
                    channel = tunnel.openChannel(host, dstPort, output)
                    if (channel == null) {
                        reply(output, 0x05)
                        return
                    }
                    reply(output, 0x00)
                    socket.soTimeout = 0
                    // Pump client -> tunnel; tunnel -> client is done by receiver
                    val buf = ByteArray(32768)
                    while (channel.open && tunnel.connected) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (n > 0) tunnel.sendData(channel, buf, 0, n)
                    }
                }
                0x03 -> { // UDP ASSOCIATE
                    udpSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
                    val udpPort = udpSocket.localPort
                    val replyBytes = ByteArray(10)
                    replyBytes[0] = 0x05; replyBytes[1] = 0x00; replyBytes[2] = 0x00; replyBytes[3] = 0x01
                    replyBytes[4] = 127; replyBytes[5] = 0; replyBytes[6] = 0; replyBytes[7] = 1
                    replyBytes[8] = (udpPort shr 8).toByte(); replyBytes[9] = udpPort.toByte()
                    output.write(replyBytes)
                    output.flush()
                    socket.soTimeout = 0
                    udpRelayLoop(udpSocket, socket)
                }
                else -> reply(output, 0x07)
            }
        } catch (_: Exception) {
            // client went away
        } finally {
            val tunnel = clientProvider()
            if (channel != null && tunnel != null) {
                try { tunnel.closeChannel(channel) } catch (_: Exception) {}
            }
            try { udpSocket?.close() } catch (_: Exception) {}
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun reply(output: OutputStream, rep: Int) {
        output.write(byteArrayOf(0x05, rep.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        output.flush()
    }

    /** UDP relay: DNS (port 53) forwarded as DNS-over-TCP via the tunnel. */
    private fun udpRelayLoop(udp: DatagramSocket, control: Socket) {
        val buf = ByteArray(65535)
        var loggedDrop = false
        while (!control.isClosed) {
            val packet = DatagramPacket(buf, buf.size)
            try {
                udp.receive(packet)
            } catch (_: Exception) {
                break
            }
            val data = packet.data.copyOf(packet.length)
            // SOCKS UDP header: RSV(2) FRAG(1) ATYP(1) DST PORT(2) DATA
            if (data.size < 4) continue
            val frag = data[2].toInt() and 0xFF
            if (frag != 0) continue
            val atyp = data[3].toInt() and 0xFF
            var idx = 4
            val host: String = when (atyp) {
                0x01 -> {
                    if (data.size < idx + 4) continue
                    val h = InetAddress.getByAddress(data.copyOfRange(idx, idx + 4)).hostAddress ?: continue
                    idx += 4; h
                }
                0x03 -> {
                    if (data.size < idx + 1) continue
                    val len = data[idx].toInt() and 0xFF; idx += 1
                    if (data.size < idx + len) continue
                    val h = String(data, idx, len, Charsets.UTF_8); idx += len; h
                }
                0x04 -> {
                    if (data.size < idx + 16) continue
                    val h = InetAddress.getByAddress(data.copyOfRange(idx, idx + 16)).hostAddress ?: continue
                    idx += 16; h
                }
                else -> continue
            }
            if (data.size < idx + 2) continue
            val dstPort = ((data[idx].toInt() and 0xFF) shl 8) or (data[idx + 1].toInt() and 0xFF)
            idx += 2
            val payload = data.copyOfRange(idx, data.size)
            val header = data.copyOfRange(0, idx)

            if (dstPort != 53) {
                if (!loggedDrop) {
                    SmtpLog.log("Dropping non-DNS UDP (tunnel is TCP-only)")
                    loggedDrop = true
                }
                continue
            }

            // DNS over TCP through a tunnel channel
            val tunnel = clientProvider()
            if (tunnel == null || !tunnel.connected) continue
            Thread({
                try {
                    val pipeOut = PipedOutputStream()
                    val pipeIn = PipedInputStream(pipeOut, 65536)
                    val ch = tunnel.openChannel(host, 53, pipeOut) ?: return@Thread
                    val framed = ByteBuffer.allocate(2 + payload.size)
                    framed.putShort(payload.size.toShort())
                    framed.put(payload)
                    tunnel.sendData(ch, framed.array(), 0, framed.array().size)

                    // Read 2-byte length + response
                    val lenBuf = ByteArray(2)
                    if (!readFully(pipeIn, lenBuf, 2)) { tunnel.closeChannel(ch); return@Thread }
                    val respLen = ((lenBuf[0].toInt() and 0xFF) shl 8) or (lenBuf[1].toInt() and 0xFF)
                    val resp = ByteArray(respLen)
                    if (!readFully(pipeIn, resp, respLen)) { tunnel.closeChannel(ch); return@Thread }
                    tunnel.closeChannel(ch)

                    val outPacket = header + resp
                    udp.send(DatagramPacket(outPacket, outPacket.size, packet.address, packet.port))
                } catch (_: Exception) {
                    // DNS query failed; client will retry
                }
            }, "dns-relay").apply { isDaemon = true }.start()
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
}
