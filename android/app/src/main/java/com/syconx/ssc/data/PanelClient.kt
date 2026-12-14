package com.syconx.ssc.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL

/** Why a request to the panel failed, in terms the UI can explain. */
sealed class PanelException(message: String) : Exception(message) {
    class InvalidUrl : PanelException("invalid panel address")
    class Unauthorized : PanelException("token rejected")
    class Forbidden : PanelException("no panel access")
    class RateLimited : PanelException("too many attempts")
    class Unavailable(val detail: String) : PanelException(detail)
    class Network(cause: Throwable) : PanelException(cause.message ?: "network error")
    class BadResponse : PanelException("unexpected response")
}

/** Talks to the panel's read-only API. It only ever sends GET requests. */
class PanelClient(baseUrl: String, private val token: String) {

    private val base: String = normalizeBaseUrl(baseUrl) ?: throw PanelException.InvalidUrl()

    suspend fun overview(): Overview = PanelJson.overview(get("overview"))
    suspend fun live(since: Long): Live = PanelJson.live(get("live?since=$since"))
    suspend fun sites(): List<Site> = PanelJson.sites(get("sites"))
    suspend fun pm2(): Pm2Overview = PanelJson.pm2(get("pm2"))
    suspend fun updates(fresh: Boolean): Updates = PanelJson.updates(get(if (fresh) "updates?fresh=1" else "updates"))
    suspend fun audit(failuresOnly: Boolean): List<AuditEntry> =
        PanelJson.audit(get(if (failuresOnly) "audit?limit=100&outcome=failure" else "audit?limit=100"))

    private suspend fun get(route: String): JSONObject = withContext(Dispatchers.IO) {
        val connection = try {
            URL("$base/api/v1/$route").openConnection() as HttpURLConnection
        } catch (e: Exception) {
            throw PanelException.InvalidUrl()
        }
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = 10_000
            // Package update checks can take a while on the server.
            connection.readTimeout = if (route.startsWith("updates")) 120_000 else 20_000
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("Authorization", "Bearer $token")
            connection.setRequestProperty("Accept", "application/json")
            val code = connection.responseCode
            val body = (if (code in 200..299) connection.inputStream else connection.errorStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            when (code) {
                in 200..299 -> try {
                    JSONObject(body)
                } catch (e: JSONException) {
                    throw PanelException.BadResponse()
                }
                401 -> throw PanelException.Unauthorized()
                403 -> throw PanelException.Forbidden()
                429 -> throw PanelException.RateLimited()
                // A redirect or an HTML page means this is not the panel's API
                // (an old panel version, or the wrong address).
                in 300..399, 404 -> throw PanelException.BadResponse()
                else -> throw PanelException.Unavailable(errorMessage(body) ?: "HTTP $code")
            }
        } catch (e: PanelException) {
            throw e
        } catch (e: IOException) {
            throw PanelException.Network(e)
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        /**
         * Turns what the user typed into the panel's base URL: adds https://
         * when no scheme is given and drops a trailing slash or /login.
         * Returns null when it is not a usable http(s) address.
         */
        fun normalizeBaseUrl(input: String): String? {
            var text = input.trim()
            if (text.isEmpty() || text.any { it.isWhitespace() }) return null
            if (!text.contains("://")) text = "https://$text"
            val uri = try {
                URI(text)
            } catch (e: Exception) {
                return null
            }
            val scheme = uri.scheme?.lowercase() ?: return null
            if (scheme != "https" && scheme != "http") return null
            val host = uri.host ?: return null
            if (uri.userInfo != null || uri.query != null || uri.fragment != null) return null
            var path = (uri.path ?: "").trimEnd('/')
            if (path.endsWith("/login")) path = path.removeSuffix("/login")
            val port = if (uri.port == -1) "" else ":${uri.port}"
            return "$scheme://${host.lowercase()}$port$path"
        }

        fun errorMessage(body: String): String? = try {
            JSONObject(body).optString("error").takeIf { it.isNotBlank() }
        } catch (e: JSONException) {
            null
        }
    }
}
