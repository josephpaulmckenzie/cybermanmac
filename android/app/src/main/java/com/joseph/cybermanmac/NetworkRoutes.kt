package com.joseph.cybermanmac

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log

/**
 * Selects and pins each request to the explicitly selected transport.
 * A missing route is an error; requests never fall back to the default network.
 */
class NetworkRoutes(context: Context) {
    private val connectivity =
        context.getSystemService(ConnectivityManager::class.java)
    private val wifiLock = Any()
    private val trustedWifiNetworks = linkedSetOf<Network>()
    private val acknowledgedWifiNetworks = linkedSetOf<Network>()

    fun networkFor(mode: ConnectionMode, endpointAddress: String): Network? {
        return when (mode) {
            // Keep Tailscale selection unchanged: it must use the active VPN.
            ConnectionMode.TAILSCALE -> {
                val network = connectivity.activeNetwork
                if (network == null) {
                    logNetworkSnapshot(mode, endpointAddress, null, null, false, false)
                    null
                } else {
                    val caps = connectivity.getNetworkCapabilities(network)
                    val selected = if (
                        caps != null && ConnectionPolicy.isNetworkCompatible(
                            mode,
                            hasVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                            hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                            isTrusted = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
                        )
                    ) {
                        network
                    } else {
                        null
                    }
                    logNetworkSnapshot(
                        mode,
                        endpointAddress,
                        network,
                        caps,
                        selected != null,
                        routeExists(network, endpointAddress)
                    )
                    selected
                }
            }
            ConnectionMode.LOCAL_WIFI -> localWifiNetworkFor(endpointAddress)
        }
    }

    private fun localWifiNetworkFor(endpointAddress: String): Network? {
        val candidates = synchronized(wifiLock) {
            trustedWifiNetworks.filter { it in acknowledgedWifiNetworks }
        }
        val destination = ConnectionPolicy.numericAddress(endpointAddress)
        if (destination == null) {
            logNetworkSnapshot(
                ConnectionMode.LOCAL_WIFI,
                endpointAddress,
                null,
                null,
                false,
                false
            )
            return null
        }
        if (candidates.isEmpty()) {
            logNetworkSnapshot(
                ConnectionMode.LOCAL_WIFI,
                endpointAddress,
                null,
                null,
                false,
                false
            )
        }

        for (candidate in candidates) {
            val isTracked = synchronized(wifiLock) {
                candidate in trustedWifiNetworks && candidate in acknowledgedWifiNetworks
            }
            val capabilities = connectivity.getNetworkCapabilities(candidate)
            val linkProperties = connectivity.getLinkProperties(candidate)
            val compatible = capabilities?.let {
                ConnectionPolicy.isNetworkCompatible(
                    ConnectionMode.LOCAL_WIFI,
                    hasVpn = it.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                    hasWifi = it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    isTrusted = it.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
                )
            } == true
            val hasRoute = linkProperties?.routes?.any { it.matches(destination) } == true
            val stillAcknowledged = synchronized(wifiLock) {
                candidate in trustedWifiNetworks && candidate in acknowledgedWifiNetworks
            }
            val isUsable = ConnectionPolicy.isUsableLocalWifi(
                isCurrent = isTracked && capabilities != null && linkProperties != null,
                isAcknowledged = stillAcknowledged,
                hasWifi = capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true,
                hasVpn = capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
                isTrusted = capabilities?.hasCapability(
                    NetworkCapabilities.NET_CAPABILITY_TRUSTED
                ) == true,
                hasRouteToMac = compatible && hasRoute
            )
            logNetworkSnapshot(
                ConnectionMode.LOCAL_WIFI,
                endpointAddress,
                candidate,
                capabilities,
                isUsable,
                hasRoute,
                acknowledged = stillAcknowledged
            )

            if (isUsable) {
                return candidate
            }

            // A disconnected or no-longer-Wi-Fi candidate must not remain selectable.
            if (capabilities == null || !compatible) {
                synchronized(wifiLock) {
                    trustedWifiNetworks.remove(candidate)
                    acknowledgedWifiNetworks.remove(candidate)
                }
            }
        }
        return null
    }

    private fun routeExists(network: Network, endpointAddress: String): Boolean {
        val destination = ConnectionPolicy.numericAddress(endpointAddress) ?: return false
        return connectivity.getLinkProperties(network)?.routes?.any { it.matches(destination) } == true
    }

    private fun logNetworkSnapshot(
        mode: ConnectionMode,
        endpointAddress: String,
        network: Network?,
        capabilities: NetworkCapabilities?,
        selected: Boolean,
        hasRouteToHost: Boolean,
        acknowledged: Boolean? = null
    ) {
        val transports = mutableListOf<String>()
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
            transports.add("WIFI")
        }
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) {
            transports.add("VPN")
        }
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) {
            transports.add("CELLULAR")
        }
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) {
            transports.add("ETHERNET")
        }
        val trusted =
            capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED) == true
        val internet =
            capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
        val validated =
            capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        Log.i(
            TAG,
            "network_selection mode=$mode host=$endpointAddress networkId=$network " +
                "selected=$selected transports=${transports.joinToString("|")} " +
                "trusted=$trusted internet=$internet validated=$validated " +
                "acknowledged=$acknowledged routeToHost=$hasRouteToHost"
        )
    }

    fun trustedLocalWifiAvailable(): Boolean =
        synchronized(wifiLock) { trustedWifiNetworks.isNotEmpty() }

    fun localWifiAcknowledged(): Boolean =
        synchronized(wifiLock) {
            trustedWifiNetworks.any { it in acknowledgedWifiNetworks }
        }

    fun acknowledgeCurrentLocalWifi(): Boolean = synchronized(wifiLock) {
        val network = trustedWifiNetworks.firstOrNull() ?: return@synchronized false
        acknowledgedWifiNetworks.add(network)
    }

    fun register(onChanged: () -> Unit): List<ConnectivityManager.NetworkCallback> {
        val defaultCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = onChanged()
            override fun onLost(network: Network) = onChanged()
            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) = onChanged()
        }
        val wifiCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = onChanged()

            override fun onLost(network: Network) {
                synchronized(wifiLock) {
                    trustedWifiNetworks.remove(network)
                    acknowledgedWifiNetworks.remove(network)
                }
                onChanged()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) {
                val compatible = ConnectionPolicy.isNetworkCompatible(
                    ConnectionMode.LOCAL_WIFI,
                    hasVpn = networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                    hasWifi = networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    isTrusted = networkCapabilities.hasCapability(
                        NetworkCapabilities.NET_CAPABILITY_TRUSTED
                    )
                )
                synchronized(wifiLock) {
                    if (compatible) {
                        trustedWifiNetworks.add(network)
                    } else {
                        trustedWifiNetworks.remove(network)
                        acknowledgedWifiNetworks.remove(network)
                    }
                }
                onChanged()
            }
        }
        connectivity.registerDefaultNetworkCallback(defaultCallback)
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build(),
            wifiCallback
        )
        return listOf(defaultCallback, wifiCallback)
    }

    fun unregister(callbacks: List<ConnectivityManager.NetworkCallback>) {
        callbacks.forEach { callback ->
            try {
                connectivity.unregisterNetworkCallback(callback)
            } catch (_: Exception) {
                // Already unregistered during Activity teardown.
            }
        }
        synchronized(wifiLock) {
            trustedWifiNetworks.clear()
            acknowledgedWifiNetworks.clear()
        }
    }

    private companion object {
        const val TAG = "CybermanMacNetwork"
    }
}
