package app.localgatekeys.android.sync

import app.localgatekeys.core.sync.CapabilityPinStore
import app.localgatekeys.core.sync.CapabilityPins
import java.io.File
import java.io.FileOutputStream

/**
 * This phone's capability pins (core [CapabilityPins]): `noBackupFilesDir/sync-capability-pins.json`, plain JSON with
 * group and device ids and feature names only. App-private, in the folder Android never backs up or moves to another
 * device, and never part of the vault, so a pin stays on this phone. Losing or damaging it only reopens the window in
 * which first-kind capability files count (the behaviour before pins).
 */
class CapabilityPinFile(val file: File) : CapabilityPinStore {
    override fun read(): ByteArray? = try {
        if (!file.isFile) {
            null
        } else {
            file.inputStream().use { input ->
                val buf = ByteArray(CapabilityPins.MAX_BYTES + 1)
                var n = 0
                while (n < buf.size) {
                    val r = input.read(buf, n, buf.size - n)
                    if (r < 0) break
                    n += r
                }
                buf.copyOf(n)
            }
        }
    } catch (e: Exception) {
        null
    }

    /** Temp file in the same directory, fsync, atomic rename. */
    override fun write(data: ByteArray) {
        val dir = file.absoluteFile.parentFile ?: throw java.io.IOException("no parent directory")
        dir.mkdirs()
        val tmp = File(dir, ".${file.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(data)
                out.fd.sync()
            }
            if (!tmp.renameTo(file)) {
                java.nio.file.Files.move(
                    tmp.toPath(), file.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                )
            }
        } finally {
            if (tmp.exists()) tmp.delete()
        }
    }

    override fun toString(): String = "CapabilityPinFile(${file.name})"

    companion object {
        const val FILE_NAME = "sync-capability-pins.json"
    }
}
