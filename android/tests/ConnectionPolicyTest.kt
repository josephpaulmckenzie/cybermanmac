package com.joseph.cybermanmac

fun main() {
    check(ConnectionPolicy.validateAddress(ConnectionMode.TAILSCALE, "100.64.0.1") == null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.TAILSCALE, "100.127.255.254") == null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.TAILSCALE, "fd7a:115c:a1e0::1234") == null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.TAILSCALE, "192.168.1.20") != null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.TAILSCALE, "100.128.0.1") != null)

    check(ConnectionPolicy.validateAddress(ConnectionMode.LOCAL_WIFI, "192.168.1.20") == null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.LOCAL_WIFI, "10.0.0.5") == null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.LOCAL_WIFI, "fd12:3456::1") == null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.LOCAL_WIFI, "8.8.8.8") != null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.LOCAL_WIFI, "mac.local") != null)
    check(ConnectionPolicy.validateAddress(ConnectionMode.LOCAL_WIFI, "192.168.1.999") != null)

    check(ConnectionPolicy.modeForLegacyEndpoint("") == ConnectionMode.TAILSCALE)
    check(ConnectionPolicy.modeForLegacyEndpoint("100.80.12.3") == ConnectionMode.TAILSCALE)
    check(ConnectionPolicy.modeForLegacyEndpoint("fd7a:115c:a1e0::1234") == ConnectionMode.TAILSCALE)
    check(ConnectionPolicy.modeForLegacyEndpoint("192.168.1.20") == ConnectionMode.LOCAL_WIFI)
    check(ConnectionPolicy.isNetworkCompatible(ConnectionMode.TAILSCALE, true, true, true))
    check(!ConnectionPolicy.isNetworkCompatible(ConnectionMode.TAILSCALE, false, true, true))
    check(ConnectionPolicy.isNetworkCompatible(ConnectionMode.LOCAL_WIFI, false, true, true))
    check(!ConnectionPolicy.isNetworkCompatible(ConnectionMode.LOCAL_WIFI, true, true, true))
    check(!ConnectionPolicy.isNetworkCompatible(ConnectionMode.LOCAL_WIFI, false, true, false))

    // A current, acknowledged Wi-Fi route to the selected Mac is usable.
    check(ConnectionPolicy.isUsableLocalWifi(true, true, true, false, true, true))
    // A disconnected/replaced Network and a newly seen unacknowledged Network are rejected.
    check(!ConnectionPolicy.isUsableLocalWifi(false, true, true, false, true, true))
    check(!ConnectionPolicy.isUsableLocalWifi(true, false, true, false, true, true))
    // Missing Wi-Fi, VPN candidates, untrusted Wi-Fi, or no route must stop before opening a socket.
    check(!ConnectionPolicy.isUsableLocalWifi(true, true, false, false, true, true))
    check(!ConnectionPolicy.isUsableLocalWifi(true, true, true, true, true, true))
    check(!ConnectionPolicy.isUsableLocalWifi(true, true, true, false, false, true))
    check(!ConnectionPolicy.isUsableLocalWifi(true, true, true, false, true, false))

    // Selecting local mode never changes the Tailscale profile's VPN-only rule.
    check(ConnectionPolicy.isNetworkCompatible(ConnectionMode.TAILSCALE, true, false, true))
    check(!ConnectionPolicy.isNetworkCompatible(ConnectionMode.TAILSCALE, false, true, true))

    check(ConnectionPolicy.validatePort(1) == null)
    check(ConnectionPolicy.validatePort(65535) == null)
    check(ConnectionPolicy.validatePort(0) != null)
    check(ConnectionPolicy.validatePort(65536) != null)
    check(ConnectionPolicy.urlHost("192.168.1.20") == "192.168.1.20")
    check(ConnectionPolicy.urlHost("fd7a:115c:a1e0::1") == "[fd7a:115c:a1e0::1]")
    println("Connection policy checks passed")
}
