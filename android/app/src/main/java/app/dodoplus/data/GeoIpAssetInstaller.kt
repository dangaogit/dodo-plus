package app.dodoplus.data

import android.content.Context
import android.net.Uri
import java.io.File

internal class GeoIpAssetInstaller(private val context: Context, root: File) {
    private val file = root.resolve("GeoLite2-Country.mmdb")

    fun install(): String? {
        if (!file.exists() && context.assets.list("").orEmpty().contains(file.name)) {
            file.replace { out -> context.assets.open(file.name).use { it.copyTo(out) } }
        }
        return file.takeIf { it.isFile }?.absolutePath
    }

    fun import(uri: Uri, reload: (String) -> Boolean) {
        require(uri.scheme == "content")
        val staged = File.createTempFile("geo", ".mmdb", file.parentFile)
        try {
            requireNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                staged.outputStream().use { out -> input.copyTo(out) }
            }
            require(reload(staged.absolutePath)) { "无法加载该 GeoIP 数据库" }
            check(staged.renameTo(file)) { "GeoIP 文件替换失败" }
        } finally {
            staged.delete()
        }
    }
}
