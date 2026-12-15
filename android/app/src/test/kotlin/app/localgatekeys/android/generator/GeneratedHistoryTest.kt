package app.localgatekeys.android.generator

import app.localgatekeys.android.backup.BackupExporter
import app.localgatekeys.android.backup.INSTALL_ID
import app.localgatekeys.android.backup.TEST_KDF
import app.localgatekeys.android.detail.FakeClipboardSink
import app.localgatekeys.android.detail.SecretClipboard
import app.localgatekeys.android.editor.CountingStore
import app.localgatekeys.android.editor.EditorKind
import app.localgatekeys.android.editor.NOW
import app.localgatekeys.android.editor.SaveResult
import app.localgatekeys.android.editor.editor
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.trash.InMemoryLocalData
import app.localgatekeys.android.trash.LocalData
import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.android.unlock.ManualScheduler
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.core.backup.PhoneBackupFormat
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.password.GeneratedHistoryRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Recently generated on the phone (contract 2026-12-01 G2, G3, G4, G8). */
class GeneratedHistoryTest {
    private val clock = TestClock(NOW)

    private fun history(local: LocalDataHosting, store: CountingStore = CountingStore()) =
        GeneratedHistory(local, store, CountingRandom(), now = { clock.now })

    /** A vault that is locked: no local data, every save refused. */
    private class Locked : LocalDataHosting {
        override val localData: LocalData? = null
        override fun commitLocalData(data: LocalData) = error("locked")
    }

    @Test fun record_keeps_the_value_newest_first_with_a_random_hex_id() {
        val local = InMemoryLocalData()
        val h = history(local)
        assertTrue(h.record("first-pass"))
        clock.now += 5
        assertTrue(h.record("second-pass", label = "  Mail  "))
        val rows = h.entries()
        assertEquals(listOf("second-pass", "first-pass"), rows.map { it.value })
        assertEquals("Mail", rows[0].label)
        assertTrue(rows.all { GeneratedHistoryRules.isValidId(it.id) })
        assertEquals(2, local.localData!!.generatedHistory.size)
    }

    @Test fun taking_the_same_value_again_moves_it_up() {
        val h = history(InMemoryLocalData())
        h.record("a"); clock.now += 1
        h.record("b"); clock.now += 1
        h.record("a")
        assertEquals(listOf("a", "b"), h.entries().map { it.value })
    }

    @Test fun locked_shows_nothing_and_records_nothing() {
        val h = history(Locked())
        assertFalse(h.record("x"))
        assertEquals(emptyList<Any>(), h.entries())
        assertFalse(h.clear())
    }

    @Test fun a_failed_save_is_swallowed() {
        val local = InMemoryLocalData().also { it.failSaves = true }
        assertFalse(history(local).record("x"))
    }

    @Test fun delete_and_clear() {
        val h = history(InMemoryLocalData())
        h.record("a"); clock.now += 1; h.record("b")
        val b = h.entries().first()
        assertTrue(h.delete(b.id))
        assertTrue(h.delete(b.id)) // idempotent
        assertEquals(listOf("a"), h.entries().map { it.value })
        assertTrue(h.clear())
        assertEquals(emptyList<Any>(), h.entries())
    }

    @Test fun record_on_use_then_saving_the_login_prunes_it() {
        val store = CountingStore()
        val local = InMemoryLocalData()
        val h = history(local, store)
        // "Use this password" in the editor: recorded with the draft's title.
        val e = editor(store, kind = EditorKind.WEB)
        e.set("label", "Shop"); e.set("username", "me"); e.set("origin", "https://shop.example")
        e.set("password", "Gen-Pass-1"); h.record("Gen-Pass-1", label = e.value(e.titleKey))
        assertEquals("Shop", h.entries().single().label)
        assertEquals(SaveResult.SAVED, e.save())
        // The read view filters straight away; the save path then writes the pruned list.
        assertEquals(emptyList<Any>(), h.entries())
        assertEquals(1, local.localData!!.generatedHistory.size)
        assertTrue(h.pruneSaved())
        assertEquals(0, local.localData!!.generatedHistory.size)
    }

    @Test fun a_note_with_the_same_text_does_not_prune() {
        val store = CountingStore()
        val h = history(InMemoryLocalData(), store)
        h.record("Gen-Pass-2")
        val n = editor(store, kind = EditorKind.NOTE)
        n.set("title", "Gen-Pass-2")
        assertEquals(SaveResult.SAVED, n.save())
        assertEquals(1, h.entries().size)
    }

    @Test fun the_duress_vault_keeps_its_own_list() {
        val real = InMemoryLocalData()
        val duress = InMemoryLocalData()
        history(real).record("real-one")
        history(duress).record("duress-one")
        assertEquals(listOf("real-one"), history(real).entries().map { it.value })
        assertEquals(listOf("duress-one"), history(duress).entries().map { it.value })
    }

    @Test fun copy_in_the_generator_records_once() {
        TestWordlist.install()
        val local = InMemoryLocalData()
        val settings = AppSettings(MemoryStore())
        val clipboard = SecretClipboard(FakeClipboardSink(), settings, ManualScheduler(clock), clock).also { it.focusChanged(true) }
        val queue = ArrayDeque<() -> Unit>()
        val m = GeneratorModel(
            GeneratorDefaults(settings), StepRandom(), clipboard, PassphraseWordlist.packaged, post = { queue.addLast(it) }, t = EnglishTxt(),
            history = history(local), io = { it() },
        )
        m.start()
        while (queue.isNotEmpty()) queue.removeFirst()()
        assertEquals("opening the generator records nothing", 0, local.localData!!.generatedHistory.size)
        m.regenerate()
        assertEquals("a re-roll records nothing", 0, local.localData!!.generatedHistory.size)
        m.copy(); m.copy()
        while (queue.isNotEmpty()) queue.removeFirst()()
        assertEquals(listOf(m.value), m.state.value.recent.map { it.value })
        val id = m.state.value.recent.single().id
        m.toggleReveal(id)
        assertTrue(id in m.state.value.revealed)
        m.hideAll()
        assertTrue(m.state.value.revealed.isEmpty())
        m.clearRecent()
        while (queue.isNotEmpty()) queue.removeFirst()()
        assertTrue(m.state.value.recent.isEmpty())
        assertFalse(m.state.value.toString().contains(m.value))
    }

    @Test fun never_in_the_store_sync_reads_nor_in_the_phone_backup() {
        val store = CountingStore()
        val e = editor(store, kind = EditorKind.WEB)
        e.set("label", "Other"); e.set("username", "u"); e.set("password", "unrelated"); e.set("origin", "https://other.example")
        assertEquals(SaveResult.SAVED, e.save())
        val h = history(InMemoryLocalData(), store)
        h.record("Never-Leaves-This-Phone")
        val stored = store.snapshot.records.values.joinToString { String(CanonicalJson.encode(it, Dialect.UTF8), Charsets.UTF_8) }
        assertFalse(stored.contains("Never-Leaves-This-Phone"))
        val bytes = BackupExporter(store, clock, CountingRandom(), "1.0.0", installId = { INSTALL_ID }, isPro = { true }, kdf = TEST_KDF)
            .export("correct horse battery staple 42")
        val backup = PhoneBackupFormat.read(bytes, "correct horse battery staple 42")
        assertFalse(backup.toString().contains("Never-Leaves-This-Phone"))
        assertFalse(backup.states.joinToString { it.item.toString() }.contains("Never-Leaves-This-Phone"))
    }

    @Test fun local_data_round_trips_the_list_and_old_files_load() {
        val e = GeneratedHistoryRules.Entry("00000000000000aa", "vé", NOW, "https://example.com")
        val d = LocalData(generatedHistory = listOf(e), extra = mapOf("future_key" to JsonValue.Str("kept")))
        val back = LocalData.decode(LocalData.encode(d))
        assertEquals(listOf(e), back.generatedHistory)
        assertEquals(JsonValue.Str("kept"), back.extra["future_key"])
        assertNull(back.extra[LocalData.GENERATED_HISTORY])
        // Older file: no key at all; and no key is written for an empty list.
        val old = LocalData.decode(LocalData.encode(LocalData.EMPTY))
        assertEquals(emptyList<Any>(), old.generatedHistory)
        assertFalse(String(LocalData.encode(LocalData.EMPTY), Charsets.UTF_8).contains(LocalData.GENERATED_HISTORY))
        assertFalse(d.toString().contains("vé"))
    }

    @Test fun a_malformed_list_reads_as_empty_and_never_resets_the_file() {
        val base = String(LocalData.encode(LocalData(extra = mapOf("future_key" to JsonValue.Int(1)))), Charsets.UTF_8)
        val wrongType = base.replace("\"future_key\":1", "\"future_key\":1,\"generated_history\":\"nope\"")
        val d1 = LocalData.decode(wrongType.toByteArray())
        assertEquals(emptyList<Any>(), d1.generatedHistory)
        assertEquals(JsonValue.Int(1), d1.extra["future_key"])
        val badRow = base.replace(
            "\"future_key\":1",
            "\"future_key\":1,\"generated_history\":{\"entries\":[{\"id\":\"XYZ\",\"value\":\"a\",\"created_at\":1},7],\"schema\":1}",
        )
        assertEquals(emptyList<Any>(), LocalData.decode(badRow.toByteArray()).generatedHistory)
    }
}
