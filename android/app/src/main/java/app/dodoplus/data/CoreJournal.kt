package app.dodoplus.data

import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

/** Consume the embedded flight recorder incrementally. Expose event names only, never
 * arbitrary server strings, request bodies or secrets from the event payload. */
internal class CoreJournal(root: File) {
    private val path = root.resolve("diagnostics/events.jsonl")
    private var offset = 0L
    private var identity: Any? = null

    fun read(): List<UiLogEntry> = try {
        val key = java.nio.file.Files.readAttributes(path.toPath(),
            java.nio.file.attribute.BasicFileAttributes::class.java).fileKey()
        RandomAccessFile(path, "r").use { input ->
            val length = input.length()
            if (identity != key || length < offset) offset = 0
            identity = key
            if (length == offset) return@use emptyList()
            val start = maxOf(offset, length - 256 * 1024)
            input.seek(start)
            val bytes = ByteArray((length - start).toInt())
            input.readFully(bytes)
            val end = bytes.indexOfLast { it == 10.toByte() }
            if (end < 0) return@use emptyList()
            offset = start + end + 1
            bytes.decodeToString(0, end).lineSequence().mapNotNull { line ->
                val event = runCatching { JSONObject(line) }.getOrNull() ?: return@mapNotNull null
                val kind = event.optString("kind")
                if (!kind.matches(Regex("[a-zA-Z0-9_.-]{1,80}"))) return@mapNotNull null
                UiLogEntry(event.optLong("time_unix_ms"), "核心 · $kind")
            }.toList().takeLast(300)
        }
    } catch (_: IOException) {
        emptyList() // Journal not created yet or rotated while being read.
    }
}
