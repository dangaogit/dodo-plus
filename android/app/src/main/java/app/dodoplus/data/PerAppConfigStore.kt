package app.dodoplus.data

import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

// VpnService reads the new policy synchronously during establishTun.
internal fun MutableStateFlow<PerAppPolicy>.applyPolicy(
    next: PerAppPolicy, save: (PerAppPolicy) -> Unit, refresh: () -> Unit,
) {
    val previous = value
    save(next)
    value = next
    try {
        refresh()
    } catch (e: Exception) {
        value = previous
        save(previous)
        throw e
    }
}

class PerAppConfigStore(root: File) {
    private val file = root.resolve("per-app.json")
    fun load(): PerAppPolicy {
        if (!file.exists()) return PerAppPolicy()
        val json = JSONObject(file.readText())
        val apps = json.getJSONArray("packages")
        return PerAppPolicy(AppMode.valueOf(json.getString("mode")),
            (0 until apps.length()).map { apps.getString(it) }.toSet())
    }

    fun save(policy: PerAppPolicy) {
        val json = JSONObject().put("mode", policy.mode.name).put("packages", JSONArray(policy.packages))
        file.replace { it.write(json.toString().toByteArray()) }
    }
}
