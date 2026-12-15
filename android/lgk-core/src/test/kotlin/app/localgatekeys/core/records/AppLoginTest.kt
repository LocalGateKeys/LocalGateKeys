package app.localgatekeys.core.records

import app.localgatekeys.core.json.JsonValue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The `app_login` kind (an app sign-in with no website): normal form, limits and custom fields. */
class AppLoginTest {
    private fun s(v: String) = JsonValue.Str(v)

    private fun record(payload: Map<String, JsonValue>): JsonValue = JsonValue.Obj(
        linkedMapOf(
            "id" to s("88888888-aaaa-4000-8000-000000000011"), "kind" to s("app_login"), "title" to s("Bank app"),
            "created_at" to JsonValue.Int(1_789_999_900), "updated_at" to JsonValue.Int(1_789_999_950),
            "payload" to JsonValue.Obj(payload),
        ),
    )

    private fun payloadOf(v: JsonValue): Map<String, JsonValue> =
        ((v as JsonValue.Obj).fields["payload"] as JsonValue.Obj).fields

    private fun normal(payload: Map<String, JsonValue>) = Normalise.normalForm(Namespace.ITEM, record(payload))

    @Test fun is_a_phone_item_kind_with_custom_fields() {
        assertTrue("app_login" in Normalise.phoneItemKinds)
        assertTrue("app_login" in Normalise.fieldKinds)
    }

    @Test fun minimal_payload_fills_every_key() {
        assertEquals(
            mapOf("app" to s(""), "username" to s(""), "password" to s(""), "android_package" to s(""), "notes" to s(""), "template_id" to JsonValue.Null),
            payloadOf(normal(emptyMap())),
        )
    }

    @Test fun full_payload_is_kept() {
        val p = mapOf("app" to s("Northwind Bank"), "username" to s("alex"), "password" to s("pw"), "android_package" to s("com.example.bank"), "notes" to s("n"))
        val got = payloadOf(normal(p))
        assertEquals(p + ("template_id" to JsonValue.Null), got)
        assertEquals(listOf("app", "username", "password", "android_package", "notes", "template_id"), got.keys.toList())
    }

    @Test fun unknown_keys_are_rejected() {
        val e = assertFailsWith<NormaliseException> { normal(mapOf("url" to s("https://x"))) }
        assertEquals("App login payload contains unsupported data", e.detail)
    }

    @Test fun limits() {
        normal(mapOf("app" to s("a".repeat(512)), "username" to s("u".repeat(512)), "password" to s("p".repeat(4096))))
        for ((k, n) in listOf("app" to 513, "username" to 513, "password" to 4097, "notes" to 20_001)) {
            assertFailsWith<NormaliseException>(k) { normal(mapOf(k to s("x".repeat(n)))) }
        }
        assertFailsWith<NormaliseException> { normal(mapOf("app" to JsonValue.Int(1))) }
    }

    @Test fun custom_fields_are_kept() {
        val row = JsonValue.Obj(linkedMapOf("name" to s("PIN"), "value" to s("1234"), "hidden" to JsonValue.Bool(true)))
        val n = normal(mapOf("fields" to JsonValue.Arr(listOf(row))))
        assertEquals(JsonValue.Arr(listOf(row)), payloadOf(n)["fields"])
    }

    @Test fun android_package_is_stripped_and_checked() {
        assertEquals(s("com.example.app"), payloadOf(normal(mapOf("android_package" to s("  com.example.app \n"))))["android_package"])
        assertEquals(s("A1.b_2.C"), payloadOf(normal(mapOf("android_package" to s("A1.b_2.C"))))["android_package"])
        for (bad in listOf("example", "com.", ".com.x", "com.1app", "com.ex ample", "com..x", "com.exämple", "x".repeat(257))) {
            val e = assertFailsWith<NormaliseException>(bad) { normal(mapOf("android_package" to s(bad))) }
            if (bad.length <= 256) assertEquals("Android app must be a package name like com.example.app", e.detail, bad)
        }
        assertFailsWith<NormaliseException> { normal(mapOf("android_package" to JsonValue.Int(1))) }
    }

    @Test fun totp_is_kept_when_valid() {
        val t = JsonValue.Obj(linkedMapOf("secret" to s("JBSWY3DPEHPK3PXP"), "digits" to JsonValue.Int(6), "period" to JsonValue.Int(30), "algorithm" to s("SHA1")))
        val got = payloadOf(normal(mapOf("app" to s("Bank"), "totp" to t)))
        assertEquals(t, got["totp"])
        assertEquals(listOf("app", "username", "password", "android_package", "notes", "template_id", "totp"), got.keys.toList())
    }

    @Test fun totp_missing_or_null_is_omitted() {
        assertTrue("totp" !in payloadOf(normal(emptyMap())))
        assertTrue("totp" !in payloadOf(normal(mapOf("totp" to JsonValue.Null))))
    }

    @Test fun invalid_totp_is_rejected() {
        val bad = listOf(
            s("JBSWY3DPEHPK3PXP"),
            JsonValue.Obj(mapOf("secret" to JsonValue.Int(1))),
            JsonValue.Obj(mapOf("secret" to s("A"), "digits" to JsonValue.Int(5))),
            JsonValue.Obj(mapOf("secret" to s("A"), "period" to JsonValue.Int(10))),
            JsonValue.Obj(mapOf("secret" to JsonValue.Arr(emptyList()))),
        )
        for (t in bad) assertFailsWith<NormaliseException>(t.toString()) { normal(mapOf("totp" to t)) }
    }

    @Test fun totp_is_a_secret_in_history() {
        assertTrue(app.localgatekeys.core.history.ItemHistory.isSecret("app_login", "payload.totp.secret"))
    }
}
