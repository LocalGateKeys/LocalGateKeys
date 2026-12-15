package app.localgatekeys.android.settings

import java.lang.reflect.Modifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** An erase clears every preference: each key is in [AppSettings.Key.all] (or is one the erase keeps on purpose). */
class AppSettingsEraseKeysTest {
    private fun declaredKeys(): List<String> =
        AppSettings.Key::class.java.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && it.type == String::class.java }
            .map { it.isAccessible = true; it.get(null) as String }

    @Test fun every_key_is_erased_or_kept_on_purpose() {
        val keys = declaredKeys()
        assertTrue("found the keys", keys.size > 30)
        for (k in keys) assertTrue(k, k in AppSettings.Key.all || k in AppSettings.Key.keptByErase)
    }

    @Test fun erase_clears_the_emergency_folders_the_device_name_and_auto_sync() {
        val d = MemoryStore()
        d.putString(AppSettings.Key.HEIR_FOLDERS, "content://tree/a")
        d.putString(AppSettings.Key.DEVICE_NAME, "Test phone")
        d.putBoolean(AppSettings.Key.AUTO_SYNC, false)
        AppSettings(d).eraseAllExceptPending()
        assertEquals(null, d.getString(AppSettings.Key.HEIR_FOLDERS))
        assertEquals(null, d.getString(AppSettings.Key.DEVICE_NAME))
        assertEquals(null, d.getBoolean(AppSettings.Key.AUTO_SYNC))
    }
}
