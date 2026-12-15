package app.localgatekeys.android.sync

import app.localgatekeys.core.lan.Enrollment

/**
 * Device names (design 2026-11-27): this phone's "Device name" setting and the local nicknames of the other devices.
 * Rules of `check_device_name`: trimmed, 1..64 UTF-8 bytes, no character below U+0020, no U+007F; blank means unset.
 */
object DeviceNames {
    /** [raw] trimmed when it is a valid name, else null (blank or invalid). */
    fun clean(raw: String): String? {
        val t = raw.trim()
        if (t.isEmpty()) return null
        return runCatching { Enrollment.checkDeviceName(t) }.getOrNull()
    }

    /** What the field may save: blank (unset) or a valid name. */
    fun acceptable(raw: String): Boolean = raw.isBlank() || clean(raw) != null

    /** The stored name, else the platform default [model] when valid, else "Android phone". */
    fun effective(stored: String?, model: String?): String =
        stored?.let { clean(it) } ?: model?.let { clean(it) } ?: SyncWording.DEVICE_NAME

    /** [names] with each nickname winning over the name the device sent (blank nicknames are not kept). */
    fun withNicknames(names: Map<String, String?>, nicknames: Map<String, String>): Map<String, String?> = names + nicknames
}
