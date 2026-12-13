package com.joseph.cybermanmac

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Settings. The pairing token remains encrypted with AndroidKeyStore AES-GCM. */
class Prefs(context: Context) {
    private val sp: SharedPreferences =
        context.getSharedPreferences("cybermanmac", Context.MODE_PRIVATE)

    init {
        migrateConnectionProfile()
    }

    private fun migrateConnectionProfile() {
        if (sp.getBoolean("connectionProfilesMigrated", false)) return
        val oldHost = sp.getString("host", "") ?: ""
        val oldPort = sp.getInt("port", 8765)
        val edit = sp.edit()
        val legacyMode = ConnectionPolicy.modeForLegacyEndpoint(oldHost)
        if (oldHost.isNotBlank()) {
            // Keep the 2.2 endpoint in its matching profile; local HTTP requires a fresh warning.
            when (legacyMode) {
                ConnectionMode.TAILSCALE -> {
                    if (!sp.contains("tailscaleHost")) edit.putString("tailscaleHost", oldHost.trim())
                    if (!sp.contains("tailscalePort")) edit.putInt("tailscalePort", oldPort)
                }
                ConnectionMode.LOCAL_WIFI -> {
                    if (!sp.contains("localHost")) edit.putString("localHost", oldHost.trim())
                    if (!sp.contains("localPort")) edit.putInt("localPort", oldPort)
                }
            }
            edit.putString("connectionMode", legacyMode.name)
            edit.putString("localWifiAcknowledgedEndpoint", "")
        } else {
            edit.putString("connectionMode", legacyMode.name)
        }
        edit.putBoolean("connectionProfilesMigrated", true).apply()
    }

    var connectionMode: ConnectionMode
        get() = runCatching {
            ConnectionMode.valueOf(sp.getString("connectionMode", ConnectionMode.TAILSCALE.name)!!)
        }.getOrDefault(ConnectionMode.TAILSCALE)
        set(value) = sp.edit().putString("connectionMode", value.name).apply()

    var tailscaleHost: String
        get() = sp.getString("tailscaleHost", "") ?: ""
        set(value) = sp.edit().putString("tailscaleHost", value.trim()).apply()

    var tailscalePort: Int
        get() = sp.getInt("tailscalePort", sp.getInt("port", 8765))
        set(value) = sp.edit().putInt("tailscalePort", value).apply()

    var localHost: String
        get() = sp.getString("localHost", sp.getString("host", "")) ?: ""
        set(value) = sp.edit().putString("localHost", value.trim()).apply()

    var localPort: Int
        get() = sp.getInt("localPort", sp.getInt("port", 8765))
        set(value) = sp.edit().putInt("localPort", value).apply()

    /** Compatibility aliases for existing UI code; resolve to the selected profile. */
    var host: String
        get() = hostFor(connectionMode)
        set(value) = setHostFor(connectionMode, value)

    var port: Int
        get() = portFor(connectionMode)
        set(value) = setPortFor(connectionMode, value)

    fun hostFor(mode: ConnectionMode): String =
        if (mode == ConnectionMode.TAILSCALE) tailscaleHost else localHost

    fun portFor(mode: ConnectionMode): Int =
        if (mode == ConnectionMode.TAILSCALE) tailscalePort else localPort

    fun setHostFor(mode: ConnectionMode, value: String) {
        if (mode == ConnectionMode.TAILSCALE) tailscaleHost = value else localHost = value
    }

    fun setPortFor(mode: ConnectionMode, value: Int) {
        if (mode == ConnectionMode.TAILSCALE) tailscalePort = value else localPort = value
    }

    var localWifiAcknowledged: Boolean
        get() = sp.getString("localWifiAcknowledgedEndpoint", "") == "$localHost:$localPort"
        set(value) {
            sp.edit().putString(
                "localWifiAcknowledgedEndpoint",
                if (value) "$localHost:$localPort" else ""
            ).apply()
        }

    var token: String
        get() = decrypt(sp.getString("token", null))
        set(value) = sp.edit().putString("token", encrypt(value.trim())).apply()

    var commandHistory: List<String>
        get() = (sp.getString("history", "") ?: "").split("\n").filter { it.isNotBlank() }
        set(value) = sp.edit().putString("history", value.take(50).joinToString("\n")).apply()

    /** Trackpad sensitivity multiplier (0.5–4.0). */
    var sensitivity: Float
        get() = sp.getFloat("sensitivity", 1.8f)
        set(value) = sp.edit().putFloat("sensitivity", value.coerceIn(0.5f, 4.0f)).apply()

    /** Automations as a JSON array string: [{name,type,value}, …]. */
    var automationsJson: String
        get() = sp.getString("automations", "[]") ?: "[]"
        set(value) = sp.edit().putString("automations", value).apply()

    /** True once preset automations have been seeded (so deletions stick). */
    var automationsSeeded: Boolean
        get() = sp.getBoolean("automationsSeeded", false)
        set(value) = sp.edit().putBoolean("automationsSeeded", value).apply()

    /** Default screen auto-refresh interval in seconds (1, 2 or 5). */
    var screenIntervalSec: Int
        get() = sp.getInt("screenIntervalSec", 2)
        set(value) = sp.edit().putInt("screenIntervalSec", value).apply()

    fun isConfigured(mode: ConnectionMode = connectionMode): Boolean {
        val selectedHost = hostFor(mode)
        val selectedPort = portFor(mode)
        val localAcknowledged =
            sp.getString("localWifiAcknowledgedEndpoint", "") == "$selectedHost:$selectedPort"
        return selectedHost.isNotBlank() && token.isNotBlank() &&
            (mode != ConnectionMode.LOCAL_WIFI || localAcknowledged)
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getEntry("cybermanmac_key", null) as? KeyStore.SecretKeyEntry)?.let {
            return it.secretKey
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                "cybermanmac_key",
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build()
        )
        return generator.generateKey()
    }

    private fun encrypt(plain: String): String {
        if (plain.isEmpty()) return ""
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key())
            val encrypted = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP)
        } catch (_: Exception) {
            ""
        }
    }

    private fun decrypt(stored: String?): String {
        if (stored.isNullOrEmpty()) return ""
        return try {
            val raw = Base64.decode(stored, Base64.NO_WRAP)
            val iv = raw.copyOfRange(0, 12)
            val encrypted = raw.copyOfRange(12, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(encrypted), Charsets.UTF_8)
        } catch (_: Exception) {
            ""
        }
    }
}
