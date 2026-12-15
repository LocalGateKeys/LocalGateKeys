package app.localgatekeys.core.sync

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.support.DetRand
import app.localgatekeys.core.support.FixedClock
import app.localgatekeys.core.support.MemoryFolder
import app.localgatekeys.core.support.MemoryStore
import app.localgatekeys.core.support.SyncFixtures
import app.localgatekeys.core.support.SyncFixtures.INSTALL
import app.localgatekeys.core.support.SyncFixtures.KEYRING_PATH
import app.localgatekeys.core.support.SyncFixtures.T0
import app.localgatekeys.core.support.SyncFixtures.epochKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** [FolderSync.renameSelf] (Swift `test_rename_self_rewrites_only_own_name_and_others_accept_it`). */
class RenameSelfTest {
    private class Joined(val folder: MemoryFolder, val store: MemoryStore, val fs: FolderSync)

    private fun joined(label: String): Joined {
        val folder = SyncFixtures.seededFolder()
        val store = MemoryStore()
        val fs = FolderSync(folder, INSTALL)
        val pw = SyncFixtures.pwKey("1")
        fs.join(store, "Pixel", DetRand("rename|$label"), FixedClock(T0 + 1000)) { pw }
        return Joined(folder, store, fs)
    }

    private fun obj(v: JsonValue?) = (v as JsonValue.Obj).fields

    /** The ring without its MAC and without every member's `name_ct`. */
    private fun strip(r: JsonValue): JsonValue {
        val o = obj(r).toMutableMap()
        o.remove("mac")
        o["members"] = JsonValue.Arr((o["members"] as JsonValue.Arr).items.map { JsonValue.Obj(obj(it) - "name_ct") })
        return JsonValue.Obj(o)
    }

    @Test fun rename_self_rewrites_only_own_name_and_others_accept_it() {
        val j = joined("ok")
        val gk = epochKey("1")
        val me = j.store.load().sync!!.deviceId
        val before = Keyring.parse(j.folder.files[KEYRING_PATH]!!)
        assertFalse(j.fs.renameSelf(j.store, "Pixel", DetRand("same"))) // unchanged name
        assertTrue(j.fs.renameSelf(j.store, "Ilias's Pixel", DetRand("rn")))
        val after = Keyring.parse(j.folder.files[KEYRING_PATH]!!)
        assertEquals("Ilias's Pixel", Keyring.memberNames(after, gk)[me])
        assertEquals(strip(before), strip(after))
        for ((id, name) in Keyring.memberNames(before, gk)) if (id != me) assertEquals(name, Keyring.memberNames(after, gk)[id])
        assertEquals(gk, Keyring.accept(after, gk, SyncFixtures.identity("A")))
        assertContentEquals(j.folder.files[KEYRING_PATH], j.store.load().sync!!.keyring)
        val r = j.fs.runOnce(j.store, DetRand("after-rename"), FixedClock(T0 + 1100))
        assertEquals(emptyList(), r.issues.map { it.kind })
        assertFalse(j.fs.renameSelf(j.store, "Ilias's Pixel", DetRand("again")))
    }

    private fun assertNoWrite(j: Joined, ring: JsonValue) {
        val bytes = CanonicalJson.encode(ring, Dialect.UTF8)
        j.folder.files[KEYRING_PATH] = bytes
        val stored = j.store.load().sync!!.keyring
        assertFalse(j.fs.renameSelf(j.store, "New name", DetRand("x")))
        assertContentEquals(bytes, j.folder.files[KEYRING_PATH])
        assertContentEquals(stored, j.store.load().sync!!.keyring)
    }

    @Test fun wrong_epoch_writes_nothing() {
        val j = joined("epoch")
        val o = obj(Keyring.parse(j.folder.files[KEYRING_PATH]!!)).toMutableMap()
        o["epoch"] = JsonValue.Int(2)
        assertNoWrite(j, JsonValue.Obj(o))
    }

    @Test fun bad_mac_writes_nothing() {
        val j = joined("mac")
        val o = obj(Keyring.parse(j.folder.files[KEYRING_PATH]!!)).toMutableMap()
        o["mac"] = JsonValue.Str(app.localgatekeys.core.primitives.Base64Std.encode(ByteArray(32)))
        assertNoWrite(j, JsonValue.Obj(o))
    }

    @Test fun bad_name_writes_nothing() {
        val j = joined("name")
        val raw = j.folder.files[KEYRING_PATH]!!
        assertFalse(j.fs.renameSelf(j.store, "", DetRand("x")))
        assertFalse(j.fs.renameSelf(j.store, "x".repeat(65), DetRand("x")))
        assertContentEquals(raw, j.folder.files[KEYRING_PATH])
    }
}
