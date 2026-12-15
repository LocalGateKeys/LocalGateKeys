package app.localgatekeys.android.sync

import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

class DeviceNamesTest {
    @Test fun clean_trims_and_refuses_blank_long_and_control_characters() {
        assertEquals("Phone", DeviceNames.clean("  Phone "))
        assertNull(DeviceNames.clean("   "))
        assertNull(DeviceNames.clean("a\u0007b"))
        assertNull(DeviceNames.clean("a\u007Fb"))
        assertEquals("é".repeat(32), DeviceNames.clean("é".repeat(32))) // 64 UTF-8 bytes
        assertNull(DeviceNames.clean("é".repeat(33)))
        assertNull(DeviceNames.clean("a\uD800b")) // lone surrogate
    }

    @Test fun acceptable_allows_blank_as_unset() {
        assertTrue(DeviceNames.acceptable(""))
        assertTrue(DeviceNames.acceptable("Tablet"))
        assertFalse(DeviceNames.acceptable("x".repeat(65)))
    }

    @Test fun effective_name_is_stored_then_model_then_android_phone() {
        assertEquals("Mine", DeviceNames.effective("Mine", "Pixel 9"))
        assertEquals("Pixel 9", DeviceNames.effective(null, "Pixel 9"))
        assertEquals("Pixel 9", DeviceNames.effective(" ", "Pixel 9"))
        assertEquals(SyncWording.DEVICE_NAME, DeviceNames.effective(null, ""))
        assertEquals(SyncWording.DEVICE_NAME, DeviceNames.effective(null, null))
    }

    @Test fun nicknames_win_over_sent_names() {
        val names = mapOf("a" to "Windows PC", "b" to "Windows PC", "c" to null)
        assertEquals(mapOf("a" to "Office PC", "b" to "Windows PC", "c" to "Old phone"),
            DeviceNames.withNicknames(names, mapOf("a" to "Office PC", "c" to "Old phone")))
    }
}
