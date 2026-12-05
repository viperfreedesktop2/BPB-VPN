package com.bpb.smtp

import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * DNS-over-HTTPS resolver for OkHttp.
 *
 * Some networks (e.g. Iranian mobile carriers) filter or poison DNS for
 * *.workers.dev, so the system resolver fails with "No address associated
 * with hostname". This resolver asks Cloudflare / Google DoH JSON APIs
 * instead, and falls back to system DNS if DoH fails entirely.
 *
 * Bootstrap: the DoH endpoints themselves are reached via hardcoded
 * anycast IPs (1.1.1.1 / 1.0.0.1 for cloudflare-dns.com, 8.8.8.8 /
 * 8.8.4.4 for dns.google) through [BootstrapDns], so no system DNS is
 * needed to reach them. TLS SNI and certificate verification still use
 * the real DoH hostnames, and OkHttp likewise keeps SNI + hostname
 * verification against the original hostname (e.g. *.workers.dev) for
 * connections made with this resolver.
 */
object DohDns : Dns {

    private data class CacheEntry(val addresses: List<InetAddress>, val expiresAtMs: Long)

    private val cache = ConcurrentHashMap<String, CacheEntry>()

    /** Resolves only the two DoH hostnames, via hardcoded IPs. */
    private object BootstrapDns : Dns {
        override fun lookup(hostname: String): List<InetAddress> = when (hostname) {
            "cloudflare-dns.com" -> listOf(
                InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1)),
                InetAddress.getByAddress(byteArrayOf(1, 0, 0, 1))
            )
            "dns.google" -> listOf(
                InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8)),
                InetAddress.getByAddress(byteArrayOf(8, 8, 4, 4))
            )
            else -> Dns.SYSTEM.lookup(hostname)
        }
    }

    private val dohClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .dns(BootstrapDns)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .build()
    }

    private data class Provider(val label: String, val baseUrl: String)

    private val providers = listOf(
        Provider("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
        Provider("dns.google", "https://dns.google/resolve")
    )

    override fun lookup(hostname: String): List<InetAddress> {
        // IP literals need no resolution.
        if (isIpLiteral(hostname)) {
            return listOf(InetAddress.getByName(hostname))
        }

        cache[hostname]?.let { entry ->
            if (System.currentTimeMillis() < entry.expiresAtMs) {
                return entry.addresses
            }
            cache.remove(hostname)
        }

        var lastError: Exception? = null
        for (provider in providers) {
            try {
                val (addresses, ttlSec) = queryProvider(provider, hostname)
                if (addresses.isNotEmpty()) {
                    val ttlMs = maxOf(ttlSec, 60) * 1000L
                    cache[hostname] = CacheEntry(addresses, System.currentTimeMillis() + ttlMs)
                    SmtpLog.log(
                        "Resolved via DoH (${provider.label}): " +
                            addresses.joinToString(", ") { it.hostAddress ?: "" }
                    )
                    return addresses
                }
            } catch (e: Exception) {
                lastError = e
            }
        }

        // DoH failed entirely: fall back to the system resolver.
        try {
            return Dns.SYSTEM.lookup(hostname)
        } catch (e: UnknownHostException) {
            SmtpLog.log("DNS failed for $hostname (DoH and system DNS both failed)")
            throw UnknownHostException(
                "Unable to resolve host \"$hostname\": DoH failed" +
                    (lastError?.message?.let { " ($it)" } ?: "") +
                    " and system DNS failed (${e.message})"
            )
        }
    }

    /** Returns addresses + min TTL (seconds) across A and AAAA answers. */
    private fun queryProvider(provider: Provider, hostname: String): Pair<List<InetAddress>, Int> {
        val addresses = mutableListOf<InetAddress>()
        var minTtl = Int.MAX_VALUE
        for ((typeName, typeCode) in listOf("A" to 1, "AAAA" to 28)) {
            val (addrs, ttl) = queryType(provider, hostname, typeName, typeCode)
            addresses += addrs
            if (addrs.isNotEmpty()) minTtl = minOf(minTtl, ttl)
        }
        return addresses to if (minTtl == Int.MAX_VALUE) 60 else minTtl
    }

    private fun queryType(
        provider: Provider,
        hostname: String,
        typeName: String,
        typeCode: Int
    ): Pair<List<InetAddress>, Int> {
        val url = "${provider.baseUrl}?name=$hostname&type=$typeName"
        val request = Request.Builder()
            .url(url)
            .header("Accept", "application/dns-json")
            .get()
            .build()
        dohClient.newCall(request).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw UnknownHostException("DoH ${provider.label} HTTP ${resp.code}")
            }
            val body = resp.body?.string() ?: throw UnknownHostException("DoH ${provider.label} empty body")
            val json = JSONObject(body)
            val answers = json.optJSONArray("Answer") ?: return emptyList<InetAddress>() to 60
            val addresses = mutableListOf<InetAddress>()
            var minTtl = Int.MAX_VALUE
            for (i in 0 until answers.length()) {
                val ans = answers.optJSONObject(i) ?: continue
                if (ans.optInt("type") != typeCode) continue
                val data = ans.optString("data").trim()
                if (data.isEmpty()) continue
                try {
                    addresses += InetAddress.getByName(data)
                    minTtl = minOf(minTtl, ans.optInt("TTL", 60))
                } catch (_: Exception) {
                    // Skip unparsable answer data.
                }
            }
            return addresses to if (minTtl == Int.MAX_VALUE) 60 else minTtl
        }
    }

    private fun isIpLiteral(hostname: String): Boolean {
        if (hostname.contains(':')) return true // IPv6 literal
        val parts = hostname.split('.')
        return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } }
    }
}
