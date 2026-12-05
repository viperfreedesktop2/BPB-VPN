package com.bpb.smtp

import android.content.Context
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Owns the SMTP tunnel client + its local SOCKS5 server, with auto-reconnect.
 * Started by BpbVpnService before Xray (like the Go core's SSH SOCKS), so Xray's
 * `socks` outbound to 127.0.0.1:[SOCKS_PORT] and its connection verification
 * don't race the tunnel coming up.
 *
 * Config is the SmtpSettings JSON from Dart (see Profile.smtp in settings.dart).
 */
object SmtpEngine {

    /** Must match smtpPort in lib/services/xray/builds/constants.dart. */
    const val SOCKS_PORT = 1081

    /** How long [start] waits for the first tunnel connection (mirrors SSH's wait). */
    private const val FIRST_CONNECT_TIMEOUT_SEC = 20L

    @Volatile
    var running = false
        private set

    @Volatile
    private var client: SmtpTunnelClient? = null
    private var socks: Socks5Server? = null
    private var workerThread: Thread? = null

    /**
     * Starts the SOCKS server and the tunnel, waiting for the first connection.
     * Returns "" on success, or an error message (the caller then fails the VPN start).
     */
    fun start(context: Context, configJson: String): String {
        stop()
        val config = try {
            JSONObject(configJson)
        } catch (e: Exception) {
            return "SMTP settings are not valid JSON: ${e.message}"
        }
        val serverHost = config.optString("serverHost").trim()
        val serverPort = config.optInt("serverPort", 587)
        val username = config.optString("username").trim()
        val secret = config.optString("secret")
        val caCertPem = config.optString("caCertPem")
        val workerUrl = config.optString("workerUrl").trim()
        val workerKey = config.optString("workerKey").trim()
        if (serverHost.isEmpty() || username.isEmpty() || secret.isEmpty() ||
            caCertPem.isBlank() || workerUrl.isEmpty()
        ) {
            return "Configure the SMTP tunnel first in Settings → SMTP."
        }
        val caCertBytes = caCertPem.toByteArray(Charsets.UTF_8)

        SmtpLog.appContext = context.applicationContext
        running = true

        val socksServer = Socks5Server(SOCKS_PORT) { client }
        socks = socksServer
        socksServer.start()

        val firstConnect = CountDownLatch(1)
        // Written by the worker thread before countDown; the latch gives visibility.
        var firstError: String? = null

        workerThread = Thread({
            var delaySec = 2
            while (running) {
                val c = SmtpTunnelClient(
                    workerUrl = workerUrl,
                    workerKey = workerKey,
                    serverHost = serverHost,
                    serverPort = serverPort,
                    username = username,
                    secret = secret,
                    caCertBytes = caCertBytes
                )
                client = c
                c.onDisconnected = { /* loop below handles reconnect */ }
                try {
                    c.connect()
                    SmtpLog.log("SMTP tunnel connected")
                    firstConnect.countDown()
                    delaySec = 2
                    // Wait until the connection drops or we are stopped.
                    while (running && c.connected) {
                        Thread.sleep(500)
                    }
                } catch (e: Exception) {
                    SmtpLog.log("SMTP connect failed: ${e.message}")
                    if (firstError == null) firstError = e.message ?: e.toString()
                    firstConnect.countDown()
                } finally {
                    try { c.disconnect() } catch (_: Exception) {}
                    if (client === c) client = null
                }
                if (running) {
                    SmtpLog.log("SMTP reconnecting in ${delaySec}s")
                    try {
                        Thread.sleep(delaySec * 1000L)
                    } catch (_: InterruptedException) {
                        break
                    }
                    delaySec = minOf(delaySec * 2, 30)
                }
            }
        }, "smtp-engine").apply { isDaemon = true }
        workerThread?.start()

        val connected = try {
            firstConnect.await(FIRST_CONNECT_TIMEOUT_SEC, TimeUnit.SECONDS) &&
                client?.connected == true
        } catch (_: InterruptedException) {
            false
        }
        if (!connected) {
            val error = firstError
            stop()
            return if (error != null) {
                "SMTP tunnel connect failed: $error"
            } else {
                "SMTP tunnel connect timed out"
            }
        }
        return ""
    }

    fun stop() {
        running = false
        try { client?.disconnect() } catch (_: Exception) {}
        client = null
        try { socks?.stop() } catch (_: Exception) {}
        socks = null
        workerThread?.interrupt()
        workerThread = null
    }
}
