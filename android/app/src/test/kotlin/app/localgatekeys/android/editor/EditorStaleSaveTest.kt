package app.localgatekeys.android.editor

import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.android.vault.snapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A save never overwrites an item that changed (a sync, another screen) or was deleted since the editor opened it. */
class EditorStaleSaveTest {
    private val txt = EnglishTxt()

    private fun items(store: CountingStore) = VaultItem.items(store.snapshot)

    private fun body(store: CountingStore): String? =
        ((items(store)[0].record["payload"] as? app.localgatekeys.core.json.JsonValue.Obj)?.fields?.get("body") as? app.localgatekeys.core.json.JsonValue.Str)?.v

    @Test fun an_item_changed_since_it_was_opened_is_not_overwritten() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val mine = editor(store, items(store)[0])
        val other = editor(store, items(store)[0])
        other.set("body", "from elsewhere")
        assertEquals(SaveResult.SAVED, other.save())
        mine.set("body", "mine")
        assertEquals(SaveResult.FAILED, mine.save())
        assertEquals(txt.s(app.localgatekeys.android.R.string.editor_item_changed), mine.error)
        assertEquals("from elsewhere", body(store))
    }

    @Test fun a_deleted_item_is_not_brought_back() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val mine = editor(store, items(store)[0])
        assertEquals(SaveResult.SAVED, editor(store, items(store)[0]).delete())
        mine.set("body", "mine")
        assertEquals(SaveResult.FAILED, mine.save())
        assertEquals(txt.s(app.localgatekeys.android.R.string.editor_already_removed), mine.error)
        assertEquals(0, items(store).size)
    }

    private fun title(store: CountingStore): String? =
        (items(store)[0].record["title"] as? app.localgatekeys.core.json.JsonValue.Str)?.v

    @Test fun keep_my_edits_puts_the_typed_changes_on_top_of_the_newer_version() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val mine = editor(store, items(store)[0])
        val other = editor(store, items(store)[0])
        other.set("body", "from elsewhere")
        assertEquals(SaveResult.SAVED, other.save())
        mine.set("title", "my title")
        assertEquals(SaveResult.FAILED, mine.save())
        assertTrue(mine.state.value.staleEdits)

        assertTrue(mine.keepMyEdits())
        // Nothing written yet; the form shows the typed title and the other change.
        assertEquals("from elsewhere", body(store))
        assertEquals("Note 0", title(store))
        assertEquals("my title", mine.value("title"))
        assertEquals("from elsewhere", mine.value("body"))
        assertFalse(mine.state.value.staleEdits)
        assertNull(mine.error)
        assertEquals(txt.s(app.localgatekeys.android.R.string.editor_edits_kept), mine.state.value.notice)
        assertTrue(mine.hasChanges)

        assertEquals(SaveResult.SAVED, mine.save())
        assertEquals("my title", title(store))
        assertEquals("from elsewhere", body(store))
        assertNull(mine.state.value.notice)
    }

    @Test fun keep_my_edits_keeps_a_field_changed_on_both_sides_as_typed() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val mine = editor(store, items(store)[0])
        val other = editor(store, items(store)[0])
        other.set("body", "from elsewhere")
        assertEquals(SaveResult.SAVED, other.save())
        mine.set("body", "mine")
        assertEquals(SaveResult.FAILED, mine.save())
        assertTrue(mine.keepMyEdits())
        assertEquals("mine", mine.value("body"))
        assertEquals(SaveResult.SAVED, mine.save())
        assertEquals("mine", body(store))
    }

    @Test fun keep_my_edits_checks_again_against_a_later_change() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val mine = editor(store, items(store)[0])
        editor(store, items(store)[0]).apply { set("body", "first elsewhere"); assertEquals(SaveResult.SAVED, save()) }
        mine.set("title", "my title")
        assertEquals(SaveResult.FAILED, mine.save())
        assertTrue(mine.keepMyEdits())
        editor(store, items(store)[0]).apply { set("body", "second elsewhere"); assertEquals(SaveResult.SAVED, save()) }
        assertEquals(SaveResult.FAILED, mine.save())
        assertEquals("second elsewhere", body(store))
        assertTrue(mine.state.value.staleEdits)
    }

    @Test fun keep_my_edits_is_not_offered_for_a_deleted_item() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val mine = editor(store, items(store)[0])
        assertEquals(SaveResult.SAVED, editor(store, items(store)[0]).delete())
        mine.set("body", "mine")
        assertEquals(SaveResult.FAILED, mine.save())
        assertFalse(mine.state.value.staleEdits)
        assertFalse(mine.keepMyEdits())
        assertEquals("mine", mine.value("body"))
    }

    @Test fun the_same_editor_saves_again_after_its_own_save() {
        val store = CountingStore(snapshot(numberedNotes(1)))
        val e = editor(store, items(store)[0])
        e.set("body", "first")
        assertEquals(SaveResult.SAVED, e.save())
        e.set("body", "second")
        assertEquals(e.error, SaveResult.SAVED, e.save())
        assertEquals("second", body(store))
    }
}
