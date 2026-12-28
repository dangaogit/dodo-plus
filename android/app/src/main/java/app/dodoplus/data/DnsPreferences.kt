package app.dodoplus.data

import app.dodoplus.data.core.MobileCoreClient
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONException
import org.json.JSONObject

// Device-wide preferences live with the other resettable, non-backed-up VPN data.
internal data class DnsPreferences(
    val fakeIp: Boolean = false,
    val droitongCompat: Boolean = false,
    val reliableUdp: Boolean = false,
) {
    // Keep the user's choice while compatibility mode forces real answers.
    val useFakeIp get() = fakeIp && !droitongCompat

    fun applyTo(client: MobileCoreClient) = client.setDnsPreferences(useFakeIp, droitongCompat, reliableUdp)
}

internal class DnsPreferenceStore(root: File) {
    private val file = root.resolve("dns-preferences.json")

    fun load(): DnsPreferences {
        if (!file.isFile) return DnsPreferences()
        val json = try { JSONObject(file.readText()) } catch (_: JSONException) { return DnsPreferences() }
        return DnsPreferences(
            fakeIp = json.optBoolean("fakeIp", false),
            droitongCompat = json.optBoolean("droitongCompat", false),
            reliableUdp = json.optBoolean("reliableUdp", false),
        )
    }

    fun save(prefs: DnsPreferences) {
        val json = JSONObject().put("fakeIp", prefs.fakeIp).put("droitongCompat", prefs.droitongCompat)
            .put("reliableUdp", prefs.reliableUdp)
        file.replace { it.write(json.toString().toByteArray()) }
    }
}

internal fun MutableStateFlow<DnsPreferences>.applyDnsPreferences(
    next: DnsPreferences, client: MobileCoreClient, save: (DnsPreferences) -> Unit,
) {
    val previous = value
    if (next == previous) return
    save(next)
    try {
        next.applyTo(client)
    } catch (e: Exception) {
        save(previous)
        throw e
    }
    value = next
}
