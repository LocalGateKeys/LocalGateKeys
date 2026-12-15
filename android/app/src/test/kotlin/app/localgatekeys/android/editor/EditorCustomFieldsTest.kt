package app.localgatekeys.android.editor

import app.localgatekeys.android.vault.card
import app.localgatekeys.android.vault.note
import app.localgatekeys.android.vault.rec
import app.localgatekeys.android.vault.s
import app.localgatekeys.android.vault.snapshot
import app.localgatekeys.android.vault.webLogin
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.json.JsonValue.Arr
import app.localgatekeys.core.json.JsonValue.Bool
import app.localgatekeys.core.json.JsonValue.Obj
import app.localgatekeys.core.sync.StoreSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Contract 2026-11-18 F4: the Custom fields section of the editor on every kind (model, save, draft). */
class EditorCustomFieldsTest {
    private val clock = clock()

    private fun encoded(s: StoreSnapshot): Map<String, String> =
        s.records.mapValues { String(CanonicalJson.encode(it.value, Dialect.UTF8), Charsets.UTF_8) }

    private fun wrapper(store: CountingStore, id: String): Map<String, JsonValue> = (store.snapshot.records.getValue(id) as Obj).fields

    private fun record(store: CountingStore, id: String): Map<String, JsonValue> = (wrapper(store, id).getValue("record") as Obj).fields

    private fun payload(store: CountingStore, id: String): Map<String, JsonValue> = (record(store, id)["payload"] as Obj).fields

    private fun row(name: String, value: String, hidden: Boolean) =
        rec("name" to s(name), "value" to s(value), "hidden" to Bool(hidden))

    private fun fill(e: EditorModel, name: String, value: String, hidden: Boolean = true) {
        assertTrue(e.addCustomField())
        val key = e.customFields.last().key
        e.setCustomField(key, name = name, value = value, hidden = hidden)
    }

    @Test fun a_typed_item_writes_payload_fields_and_schema_2() {
        val store = CountingStore(snapshot(listOf(validCard)))
        val id = items(store)[0].id
        val e = editor(store, items(store)[0], EditorKind.CARD, clock = clock)
        assertTrue(e.customFields.isEmpty())
        fill(e, "  Branch ", "Main street", hidden = false)
        fill(e, "PIN hint", "blue")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals(Arr(listOf(row("Branch", "Main street", false), row("PIN hint", "blue", true))), payload(store, id)["fields"])
        assertEquals(JsonValue.Int(2), wrapper(store, id)["schema"])
        // Reopened: the rows load as stored and an untouched save changes nothing.
        val again = editor(store, items(store)[0], EditorKind.CARD, clock = clock)
        assertEquals(listOf("Branch", "PIN hint"), again.customFields.map { it.name })
        assertEquals(listOf(false, true), again.customFields.map { it.hidden })
        assertEquals(SaveResult.UNCHANGED, again.save())
        // Removing every row drops the key and the wrapper is back to schema 1.
        again.customFields.map { it.key }.forEach { again.removeCustomField(it) }
        assertEquals(again.error, SaveResult.SAVED, again.save())
        assertNull(payload(store, id)["fields"])
        assertEquals(JsonValue.Int(1), wrapper(store, id)["schema"])
    }

    @Test fun a_web_login_writes_record_custom_fields_and_stays_schema_1() {
        val store = CountingStore(snapshot(listOf(webLogin)))
        val item = items(store)[0]
        val e = editor(store, item, EditorKind.WEB, clock = clock)
        fill(e, "Security answer", "Blue")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        val r = record(store, item.id)
        assertEquals(Arr(listOf(row("Security answer", "Blue", true))), r["custom_fields"])
        assertNull((r["payload"] as? Obj)?.fields?.get("fields"))
        assertEquals(JsonValue.Int(1), wrapper(store, item.id)["schema"])
        val again = editor(store, items(store)[0], EditorKind.WEB, clock = clock)
        assertEquals(listOf("Security answer"), again.customFields.map { it.name })
        assertEquals(SaveResult.UNCHANGED, again.save())
    }

    @Test fun a_login_row_without_hidden_loads_hidden() {
        val stored = Obj(webLogin.fields + ("custom_fields" to Arr(listOf(rec("name" to s("Q"), "value" to s("A"))))))
        val store = CountingStore(snapshot(listOf(stored)))
        val e = editor(store, items(store)[0], EditorKind.WEB, clock = clock)
        assertEquals(listOf(true), e.customFields.map { it.hidden })
    }

    @Test fun unchanged_items_keep_their_bytes() {
        val withFields = Obj(card.fields + ("payload" to rec("brand" to s("visa"), "number" to s("4111111111111111"), "fields" to Arr(listOf(row("A", "1", false))))))
        val store = CountingStore(snapshot(listOf(webLogin, note, withFields)))
        val before = encoded(store.snapshot)
        for (item in items(store)) assertEquals(item.id, SaveResult.UNCHANGED, editor(store, item, EditorKind.of(item.kind)!!, clock = clock).save())
        assertEquals(0, store.commits)
        assertEquals(before, encoded(store.snapshot))
    }

    @Test fun a_note_keeps_its_fields_through_the_section() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val id = items(store)[0].id
        val e = editor(store, items(store)[0], EditorKind.NOTE, clock = clock)
        fill(e, "Door", "1234")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals(Arr(listOf(row("Door", "1234", true))), payload(store, id)["fields"])
        assertEquals("a note stays schema 1", JsonValue.Int(1), wrapper(store, id)["schema"])
        val again = editor(store, items(store)[0], EditorKind.NOTE, clock = clock)
        again.removeCustomField(again.customFields.single().key)
        assertEquals(SaveResult.SAVED, again.save())
        assertEquals(Arr(emptyList()), payload(store, id)["fields"])
    }

    @Test fun limits_show_inline_and_block_the_save() {
        val store = CountingStore(snapshot(listOf(validCard)))
        val e = editor(store, items(store)[0], EditorKind.CARD, clock = clock)
        assertTrue(e.addCustomField())
        val k = e.customFields.single().key
        e.setCustomField(k, value = "no name")
        assertTrue("a missing name waits for Save", e.state.value.customFieldErrors.isEmpty())
        assertEquals(SaveResult.INVALID, e.save())
        assertEquals(CustomFieldProblem.NAME_REQUIRED, e.state.value.customFieldErrors[k])
        e.setCustomField(k, name = "x".repeat(101))
        assertEquals(CustomFieldProblem.NAME_TOO_LONG, e.state.value.customFieldErrors[k])
        e.setCustomField(k, name = "n", value = "v".repeat(4097))
        assertEquals(CustomFieldProblem.VALUE_TOO_LONG, e.state.value.customFieldErrors[k])
        assertEquals(SaveResult.INVALID, e.save())
        e.setCustomField(k, value = "v".repeat(4096))
        assertTrue(e.state.value.customFieldErrors.isEmpty())
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals(1, store.commits)
    }

    @Test fun at_most_fifty_rows_and_blank_rows_are_dropped() {
        val store = CountingStore(snapshot(listOf(validCard)))
        val id = items(store)[0].id
        val e = editor(store, items(store)[0], EditorKind.CARD, clock = clock)
        repeat(50) { fill(e, "n$it", "v") }
        assertFalse(e.canAddCustomField)
        assertFalse(e.addCustomField())
        assertEquals(50, e.customFields.size)
        e.removeCustomField(e.customFields.last().key)
        assertTrue(e.addCustomField()) // a blank row: not stored
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals(49, (payload(store, id)["fields"] as Arr).items.size)
    }

    @Test fun draft_keeps_rows_and_an_old_draft_still_loads() {
        val store = CountingStore(snapshot(listOf(validCard)))
        val item = items(store)[0]
        val e = editor(store, item, EditorKind.CARD, clock = clock)
        fill(e, "PIN hint", "blue-secret-value")
        fill(e, "Branch", "Main", hidden = false)
        val d = e.draft(NOW)
        assertFalse("toString never shows values", d.toString().contains("blue-secret-value"))
        val back = EditorDraftStore.decode(EditorDraftStore.encode(d))
        assertEquals(listOf("PIN hint" to "blue-secret-value", "Branch" to "Main"), back.fields!!.map { it.name to it.value })
        assertEquals(listOf(true, false), back.fields!!.map { it.hidden })
        val resumed = EditorModel(
            store, item, EditorKind.CARD, { false }, clock, app.localgatekeys.android.unlock.CountingRandom(),
            app.localgatekeys.android.i18n.EnglishTxt(), initialValues = back.values, initialFields = back.fields,
        )
        assertEquals(listOf("PIN hint", "Branch"), resumed.customFields.map { it.name })
        assertEquals(resumed.error, SaveResult.SAVED, resumed.save())
        assertEquals(2, (payload(store, item.id)["fields"] as Arr).items.size)
        // A draft written before custom fields (no "fields" key) still loads; the editor then shows the stored rows.
        val old = EditorDraft(EditorKind.WEB, null, null, mapOf("label" to "Bank"), NOW)
        val oldBack = EditorDraftStore.decode(EditorDraftStore.encode(old))
        assertNull(oldBack.fields)
        assertEquals(old, oldBack)
    }
}
