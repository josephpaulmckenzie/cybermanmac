package com.joseph.cybermanmac

import java.net.InetAddress

enum class ConnectionMode {
    TAILSCALE,
    LOCAL_WIFI
}

/** Pure address and port validation shared by settings and the API client. */
object ConnectionPolicy {
    private val ipv4Pattern = Regex("""\d{1,3}(\.\d{1,3}){3}""")
    private val ipv6Pattern = Regex("""[0-9a-fA-F:.]+""")

    fun validatePort(port: Int): String? =
        if (port in 1..65535) null else "Port must be between 1 and 65535."

    fun modeForLegacyEndpoint(host: String): ConnectionMode {
        if (host.isBlank()) return ConnectionMode.TAILSCALE
        val address = parseIp(host.trim())
        return if (address != null && isTailscaleAddress(address)) {
            ConnectionMode.TAILSCALE
        } else {
            ConnectionMode.LOCAL_WIFI
        }
    }

    fun isNetworkCompatible(
        mode: ConnectionMode,
        hasVpn: Boolean,
        hasWifi: Boolean,
        isTrusted: Boolean
    ): Boolean = when (mode) {
        ConnectionMode.TAILSCALE -> hasVpn
        ConnectionMode.LOCAL_WIFI -> hasWifi && !hasVpn && isTrusted
    }

    /** Local mode may use only a live, acknowledged Wi-Fi route to its endpoint. */
    fun isUsableLocalWifi(
        isCurrent: Boolean,
        isAcknowledged: Boolean,
        hasWifi: Boolean,
        hasVpn: Boolean,
        isTrusted: Boolean,
        hasRouteToMac: Boolean
    ): Boolean =
        isCurrent && isAcknowledged && hasWifi && !hasVpn && isTrusted && hasRouteToMac

    /** Parse only the numeric addresses already accepted by validateAddress; never resolve DNS. */
    fun numericAddress(address: String): InetAddress? {
        val bytes = parseIp(address.trim()) ?: return null
        return try {
            InetAddress.getByAddress(address, bytes)
        } catch (_: Exception) {
            null
        }
    }

    fun validateAddress(mode: ConnectionMode, address: String): String? {
        val ip = parseIp(address.trim())
            ?: return "Enter a numeric IPv4 or IPv6 address."
        val allowed = when (mode) {
            ConnectionMode.TAILSCALE -> isTailscaleAddress(ip)
            ConnectionMode.LOCAL_WIFI -> isPrivateAddress(ip)
        }
        return if (allowed) null else when (mode) {
            ConnectionMode.TAILSCALE ->
                "Tailscale mode requires a Tailscale IPv4 (100.64–100.127) or IPv6 address."
            ConnectionMode.LOCAL_WIFI ->
                "Local Wi-Fi mode requires a private LAN or local IPv6 address."
        }
    }

    fun urlHost(address: String): String =
        if (address.contains(':')) "[$address]" else address

    private fun parseIp(value: String): ByteArray? {
        if (value.isEmpty() || value.contains('%')) return null
        return try {
            when {
                ipv4Pattern.matches(value) -> {
                    val parts = value.split('.').map { it.toIntOrNull() ?: return null }
                    if (parts.any { it !in 0..255 }) null
                    else ByteArray(4) { parts[it].toByte() }
                }
                value.contains(':') && ipv6Pattern.matches(value) -> {
                    InetAddress.getByName(value).address.takeIf { it.size == 16 }
                }
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun isTailscaleAddress(ip: ByteArray): Boolean {
        if (ip.size == 4) {
            val first = ip[0].toInt() and 0xff
            val second = ip[1].toInt() and 0xff
            return first == 100 && second in 64..127
        }
        val prefix = byteArrayOf(0xfd.toByte(), 0x7a, 0x11, 0x5c, 0xa1.toByte(), 0xe0.toByte())
        return ip.size == 16 && prefix.indices.all { ip[it] == prefix[it] }
    }

    private fun isPrivateAddress(ip: ByteArray): Boolean {
        if (ip.size == 4) {
            val first = ip[0].toInt() and 0xff
            val second = ip[1].toInt() and 0xff
            return first == 10 ||
                (first == 172 && second in 16..31) ||
                (first == 192 && second == 168)
        }
        return ip.size == 16 && (ip[0].toInt() and 0xfe) == 0xfc
    }
}
