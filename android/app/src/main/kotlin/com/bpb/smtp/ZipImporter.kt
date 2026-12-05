package com.bpb.smtp

import java.io.InputStream
import java.util.zip.ZipInputStream

data class ImportedConfig(
    val serverHost: String?,
    val serverPort: Int?,
    val username: String?,
    val secret: String?,
    val socksPort: Int?,
    val caCert: ByteArray?
)

/**
 * Imports the client zip produced by smtp-tunnel-adduser.
 * Looks for config.yaml and ca.crt anywhere inside the zip.
 */
object ZipImporter {

    fun import(input: InputStream): ImportedConfig {
        var configText: String? = null
        var caCert: ByteArray? = null

        ZipInputStream(input).use { zip ->
            var entry = zip.nextEntry
            while (entry != null) {
                val name = entry.name.substringAfterLast('/')
                when (name) {
                    "config.yaml", "config.yml" -> configText = zip.readBytes().toString(Charsets.UTF_8)
                    "ca.crt" -> caCert = zip.readBytes()
                }
                zip.closeEntry()
                entry = zip.nextEntry
            }
        }

        val cfg = configText?.let { parseClientYaml(it) } ?: emptyMap()
        return ImportedConfig(
            serverHost = cfg["server_host"],
            serverPort = cfg["server_port"]?.toIntOrNull(),
            username = cfg["username"],
            secret = cfg["secret"],
            socksPort = cfg["socks_port"]?.toIntOrNull(),
            caCert = caCert
        )
    }

    /**
     * Minimal YAML reader for the flat "client:" section of the generated
     * config.yaml. Handles `key: value` lines with optional quotes.
     */
    private fun parseClientYaml(text: String): Map<String, String> {
        val result = mutableMapOf<String, String>()
        var inClient = false
        for (raw in text.lineSequence()) {
            val line = raw.trimEnd()
            if (line.isBlank() || line.trimStart().startsWith("#")) continue
            val indent = line.length - line.trimStart().length
            val trimmed = line.trim()
            if (indent == 0) {
                inClient = trimmed.startsWith("client:")
                continue
            }
            if (!inClient) continue
            val idx = trimmed.indexOf(':')
            if (idx <= 0) continue
            val key = trimmed.substring(0, idx).trim()
            var value = trimmed.substring(idx + 1).trim()
            // strip inline comment (only when not quoted)
            if (!value.startsWith("\"") && !value.startsWith("'")) {
                val hash = value.indexOf(" #")
                if (hash >= 0) value = value.substring(0, hash).trim()
            }
            value = value.trim('"', '\'')
            if (value.isNotEmpty()) result[key] = value
        }
        return result
    }
}
