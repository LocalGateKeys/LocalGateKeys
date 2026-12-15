package app.localgatekeys.core.access

import app.localgatekeys.core.json.JsonValue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** A damaged expiry (enforced as expired) is never dropped by opening and saving the access settings form. */
class AccessSettingsDamagedExpiryTest {
    private fun access(expires: JsonValue) = JsonValue.Obj(mapOf("expires" to expires))

    private fun record(access: JsonValue?) =
        mapOf("scope" to JsonValue.Obj(listOfNotNull(access?.let { "access" to it }).toMap()))

    @Test fun a_damaged_expiry_reads_as_the_earliest_date_and_stays_expired_after_a_save() {
        for (bad in listOf(JsonValue.Int(20270101), JsonValue.Str("soon"), JsonValue.Str("2027-13-40"))) {
            val form = AccessRules.Settings.of(access(bad))
            assertEquals(AccessRules.DAMAGED_EXPIRY, form.expires, "$bad")
            val saved = form.write()
            assertTrue(AccessRules.effective(record(saved), AccessRules.DeviceClass.PHONE, "2026-12-09").expired, "$bad")
        }
    }

    @Test fun a_valid_or_empty_expiry_is_kept_as_it_is() {
        assertEquals("2027-01-31", AccessRules.Settings.of(access(JsonValue.Str("2027-01-31"))).expires)
        assertEquals("", AccessRules.Settings.of(access(JsonValue.Str(""))).expires)
        assertEquals("", AccessRules.Settings.of(JsonValue.Obj(emptyMap())).expires)
    }
}
