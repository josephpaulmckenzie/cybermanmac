package com.joseph.cybermanmac

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Network
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketException
import java.net.URL
import java.net.URLEncoder

/** A screenshot plus the Mac display's original pixel size (from headers). */
data class ScreenshotResult(val bitmap: Bitmap, val origWidth: Int, val origHeight: Int)

/** HTTP API client that pins every request to the explicitly selected network. */
class Api(
    private val prefs: Prefs,
    private val networkFor: (ConnectionMode, String) -> Network?
) {
    private fun conn(path: String, method: String, transfer: Boolean = false): HttpURLConnection {
        val mode = prefs.connectionMode
        val host = prefs.hostFor(mode)
        val port = prefs.portFor(mode)
        ConnectionPolicy.validateAddress(mode, host)?.let { throw IOException(it) }
        ConnectionPolicy.validatePort(port)?.let { throw IOException(it) }
        if (!prefs.isConfigured(mode)) {
            throw IOException(
                if (mode == ConnectionMode.LOCAL_WIFI) {
                    "Acknowledge the unencrypted local Wi-Fi warning in Settings first."
                } else {
                    "Configure the Mac connection in Settings first."
                }
            )
        }

        val network = networkFor(mode, host)
            ?: throw IOException(
                if (mode == ConnectionMode.TAILSCALE) {
                    "Tailscale VPN is disconnected. No request was sent."
                } else {
                    "No current acknowledged local Wi-Fi network with a route to the Mac is available. No request was sent."
                }
            )
        val url = URL("http://${ConnectionPolicy.urlHost(host)}:$port$path")
        Log.i(
            TAG,
            "openConnection begin mode=$mode host=$host networkId=$network method=$method"
        )
        val connection = try {
            network.openConnection(url) as HttpURLConnection
        } catch (e: Exception) {
            logConnectionFailure("openConnection", mode, host, e)
            throw explainNetworkFailure(e)
        }
        Log.i(TAG, "openConnection returned mode=$mode host=$host networkId=$network")
        connection.requestMethod = method
        connection.connectTimeout = 8_000
        connection.readTimeout = if (transfer) 10 * 60 * 1000 else 45_000
        connection.setRequestProperty("Authorization", "Bearer ${prefs.token}")
        return connection
    }

    private fun logConnectionFailure(
        stage: String,
        mode: ConnectionMode,
        host: String,
        error: Exception
    ) {
        var cause: Throwable? = error
        var category = "http_or_request_failure"
        while (cause != null) {
            if (cause is SocketException) {
                val message = cause.message ?: ""
                category = if (
                    message.contains("Binding socket to network") ||
                    message.contains("EPERM")
                ) {
                    "socket_binding_failure"
                } else {
                    "socket_transport_failure"
                }
                break
            }
            cause = cause.cause
        }
        Log.e(
            TAG,
            "connection_failure category=$category stage=$stage mode=$mode host=$host",
            error
        )
    }

    private fun readJson(connection: HttpURLConnection): JSONObject {
        try {
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
            val json = try {
                JSONObject(text)
            } catch (_: Exception) {
                JSONObject()
            }
            if (code !in 200..299) {
                Log.w(
                    TAG,
                    "http_response_failure mode=${prefs.connectionMode} " +
                        "host=${prefs.hostFor(prefs.connectionMode)} status=$code"
                )
                throw IOException(json.optString("error", "HTTP $code"))
            }
            return json
        } catch (e: Exception) {
            logConnectionFailure(
                "http_response",
                prefs.connectionMode,
                prefs.hostFor(prefs.connectionMode),
                e
            )
            throw explainNetworkFailure(e)
        } finally {
            connection.disconnect()
        }
    }

    private fun explainNetworkFailure(error: Exception): Exception {
        var cause: Throwable? = error
        while (cause != null) {
            if (cause is SocketException &&
                (cause.message ?: "").contains("Binding socket to network") &&
                (cause.message ?: "").contains("EPERM")
            ) {
                return IOException(
                    "Android rejected binding to the selected network (EPERM). No fallback was attempted. " +
                        "The active VPN may prohibit direct Wi-Fi access, or the Wi-Fi route may have changed.",
                    error
                )
            }
            cause = cause.cause
        }
        return error
    }

    /** URL-encode a query parameter value. */
    fun enc(value: String): String = URLEncoder.encode(value, "UTF-8")

    fun get(path: String): JSONObject = readJson(conn(path, "GET"))

    fun post(path: String, body: JSONObject): JSONObject {
        val connection = conn(path, "POST")
        try {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use {
                it.write(body.toString().toByteArray(Charsets.UTF_8))
            }
            return readJson(connection)
        } catch (e: Exception) {
            logConnectionFailure(
                "http_post",
                prefs.connectionMode,
                prefs.hostFor(prefs.connectionMode),
                e
            )
            connection.disconnect()
            throw explainNetworkFailure(e)
        }
    }

    /** Screenshot JPEG at [maxWidth] px wide, [quality] 1–100, with original dims. */
    fun screenshot2(maxWidth: Int = 1600, quality: Int = 75): ScreenshotResult {
        val connection = conn("/api/screenshot?w=$maxWidth&q=$quality", "GET")
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                val text = connection.errorStream?.bufferedReader()?.use { it.readText() } ?: ""
                val message = try {
                    JSONObject(text).optString("error", "HTTP $code")
                } catch (_: Exception) {
                    "HTTP $code"
                }
                throw IOException(message)
            }
            val origWidth = connection.getHeaderField("X-Orig-Width")?.toIntOrNull() ?: 0
            val origHeight = connection.getHeaderField("X-Orig-Height")?.toIntOrNull() ?: 0
            val bitmap = connection.inputStream.use { BitmapFactory.decodeStream(it) }
                ?: throw IOException("Could not decode screenshot")
            return ScreenshotResult(bitmap, origWidth, origHeight)
        } catch (e: Exception) {
            logConnectionFailure(
                "http_screenshot",
                prefs.connectionMode,
                prefs.hostFor(prefs.connectionMode),
                e
            )
            throw explainNetworkFailure(e)
        } finally {
            connection.disconnect()
        }
    }

    fun screenshot(maxWidth: Int = 1600): Bitmap = screenshot2(maxWidth).bitmap

    private fun multipartUpload(path: String, file: File, displayName: String): JSONObject {
        val maxUploadBytes = 100L * 1024 * 1024
        if (!file.isFile) throw IOException("Selected upload is not a readable file.")
        if (file.length() > maxUploadBytes) throw IOException("Uploads are limited to 100 MiB.")

        val boundary = "----CybermanMac${System.currentTimeMillis()}"
        val safeName = displayName
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(Regex("[\\r\\n\\\"]"), "_")
        val header = (
            "--$boundary\r\n" +
                "Content-Disposition: form-data; name=\"file\"; filename=\"$safeName\"\r\n" +
                "Content-Type: application/octet-stream\r\n\r\n"
            ).toByteArray(Charsets.UTF_8)
        val footer = "\r\n--$boundary--\r\n".toByteArray(Charsets.UTF_8)
        val connection = conn(path, "POST", transfer = true)
        try {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
            connection.setFixedLengthStreamingMode(header.size.toLong() + file.length() + footer.size)
            connection.outputStream.use { out ->
                out.write(header)
                file.inputStream().use { input -> input.copyTo(out) }
                out.write(footer)
            }
            return readJson(connection)
        } catch (e: Exception) {
            logConnectionFailure(
                "http_upload",
                prefs.connectionMode,
                prefs.hostFor(prefs.connectionMode),
                e
            )
            connection.disconnect()
            throw explainNetworkFailure(e)
        }
    }

    /** Legacy 1.0 drop-folder upload. */
    fun upload(file: File, displayName: String): JSONObject =
        multipartUpload("/api/files/upload", file, displayName)

    /** Upload into an arbitrary Mac directory (file manager). */
    fun uploadTo(dir: String, file: File, displayName: String): JSONObject =
        multipartUpload("/api/fs/upload?path=" + enc(dir), file, displayName)

    private fun downloadTo(path: String, dest: File) {
        val connection = conn(path, "GET", transfer = true)
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                val text = connection.errorStream?.bufferedReader()?.use { it.readText() } ?: ""
                val message = try {
                    JSONObject(text).optString("error", "HTTP $code")
                } catch (_: Exception) {
                    "HTTP $code"
                }
                throw IOException(message)
            }
            dest.parentFile?.mkdirs()
            connection.inputStream.use { input ->
                dest.outputStream().use { output -> input.copyTo(output) }
            }
        } catch (e: Exception) {
            logConnectionFailure(
                "http_download",
                prefs.connectionMode,
                prefs.hostFor(prefs.connectionMode),
                e
            )
            throw explainNetworkFailure(e)
        } finally {
            connection.disconnect()
        }
    }

    /** Legacy 1.0 file-drop download by name. */
    fun download(name: String, dest: File) =
        downloadTo("/api/files/download?name=" + enc(name), dest)

    /** Download an arbitrary Mac file by full path (file manager). */
    fun downloadPath(path: String, dest: File) =
        downloadTo("/api/fs/download?path=" + enc(path), dest)

    private companion object {
        const val TAG = "CybermanMacNetwork"
    }
}
