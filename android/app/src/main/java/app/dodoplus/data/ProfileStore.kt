package app.dodoplus.data

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import android.util.AtomicFile
import app.dodoplus.ffi.MobileTransportMode
import org.json.JSONObject
import java.io.File
import java.io.OutputStream
import java.util.UUID

internal fun File.replace(write: (OutputStream) -> Unit) {
    val atomic = AtomicFile(this)
    val output = atomic.startWrite()
    try {
        write(output)
        atomic.finishWrite(output)
    } catch (e: Throwable) {
        atomic.failWrite(output)
        throw e
    }
}

internal data class StoredProfile(
    val id: String, val name: String, val yaml: String, val endpoint: String,
    val user: String?, val password: String?, val transport: MobileTransportMode,
    val rulesOverride: String? = null,
) {
    fun summary(active: String?) = ProfileSummary(id, name, endpoint, user, !password.isNullOrEmpty(), transport, id == active)
}

internal fun importedProfile(previous: StoredProfile?, name: String, yaml: String, endpoint: String): StoredProfile {
    if (previous?.yaml == yaml) return previous
    val id = previous?.id ?: UUID.randomUUID().toString()
    val user = Regex("""(?m)^  username:[ \t]*(.+)$""").find(yaml)?.groupValues?.get(1)
        ?.trim(' ', '"', '\'')?.takeUnless { it in listOf("", "null", "~") }
    val tcp = Regex("""(?m)^  mode: tls_tcp\s*$""").containsMatchIn(yaml)
    return StoredProfile(id, name, yaml, endpoint, user, null,
        if (tcp) MobileTransportMode.TLS_TCP else MobileTransportMode.QUIC)
}

internal class ProfileStore(root: File, private val vault: KeystoreCredentialVault) {
    private val directory = root.resolve("profiles")
    private val activeFile = root.resolve("active")
    val activeId get() = activeFile.takeIf { it.isFile }?.readText()
    private fun file(id: String) = directory.resolve("${UUID.fromString(id)}.dodo.yaml")

    fun get(id: String): StoredProfile {
        val json = JSONObject(vault.open(id, AtomicFile(file(id)).readFully()))
        return StoredProfile(id, json.getString("name"), json.getString("yaml"), json.getString("endpoint"),
            json.optString("user").ifEmpty { null }, json.optString("password").ifEmpty { null },
            MobileTransportMode.valueOf(json.getString("transport")), json.optString("rules").ifEmpty { null })
    }

    fun summaries(): List<ProfileSummary> {
        val active = activeId
        return directory.listFiles().orEmpty().filter { it.name.endsWith(".dodo.yaml") }
            .map { get(it.name.removeSuffix(".dodo.yaml")).summary(active) }.sortedBy { it.name }
    }

    // Seal the YAML too: issued profiles can contain a session token. Persist profile and
    // credentials together so a process death can never pair new trust material with old auth.
    fun put(profile: StoredProfile) {
        val json = JSONObject().put("name", profile.name).put("yaml", profile.yaml)
            .put("endpoint", profile.endpoint).put("user", profile.user).put("password", profile.password)
            .put("transport", profile.transport.name).put("rules", profile.rulesOverride)
        val bytes = vault.seal(profile.id, json.toString())
        file(profile.id).replace { it.write(bytes) }
    }

    fun import(name: String, yaml: String, endpoint: String): String {
        require(name.isNotBlank() && name.length <= 180 && name.none { it.isISOControl() })
        val previous = summaries().firstOrNull { it.name == name }?.let { get(it.id) }
        val next = importedProfile(previous, name, yaml, endpoint)
        val id = next.id
        if (next !== previous) put(next)
        if (activeId == null) activate(id)
        return id
    }

    fun activate(id: String) {
        require(file(id).isFile)
        activeFile.replace { it.write(id.toByteArray()) }
    }

    fun delete(id: String) {
        check(file(id).delete())
        if (activeId == id) {
            activeFile.delete()
            summaries().firstOrNull()?.let { activate(it.id) }
        }
    }
}

internal fun ContentResolver.readProfile(uri: Uri): Pair<String, String> {
    require(uri.scheme == "content" || uri.scheme == "file")
    if (uri.scheme == "file") {
        val file = File(requireNotNull(uri.path)).canonicalFile
        require(file.path.startsWith("/storage/") && file.isFile) { "请使用系统文件选择器打开配置" }
    }
    val name = (if (uri.scheme == "content") query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null) else null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    } ?: uri.lastPathSegment?.substringAfterLast('/') ?: "Dodo"
    val bytes = requireNotNull(openInputStream(uri)).use { it.readNBytes(MAX_PROFILE + 1) }
    require(bytes.size <= MAX_PROFILE) { "配置文件超过 1 MiB" }
    return name.removeSuffix(".dodo.yaml").removeSuffix(".yaml") to bytes.decodeToString(throwOnInvalidSequence = true)
}

internal const val MAX_PROFILE = 1024 * 1024
