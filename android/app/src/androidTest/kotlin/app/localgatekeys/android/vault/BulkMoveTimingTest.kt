package app.localgatekeys.android.vault

import androidx.test.platform.app.InstrumentationRegistry
import app.localgatekeys.android.ui.detail.ItemCollections
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.StoreChange
import java.io.File
import java.security.SecureRandom
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Moving 300 items to a collection on a real (fsync-ing) store is one commit and finishes well inside a generous
 * bound. Before the selection was batched each item was its own commit, rewriting every blob each time.
 */
class BulkMoveTimingTest {
    private lateinit var dir: File

    @Before fun setUp() {
        dir = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "bulk-move-test")
        dir.deleteRecursively()
    }

    @After fun tearDown() {
        dir.deleteRecursively()
    }

    private fun note(k: Int): Pair<String, JsonValue> {
        val id = "00000000-0000-4000-8000-%012d".format(k)
        val record = JsonValue.Obj(
            linkedMapOf(
                "id" to JsonValue.Str(id), "kind" to JsonValue.Str("note"), "title" to JsonValue.Str("Note $k"),
                "created_at" to JsonValue.Int(1_700_000_000), "updated_at" to JsonValue.Int(1_700_000_000L + k),
                "favorite" to JsonValue.Bool(false), "tags" to JsonValue.Arr(emptyList()),
                "payload" to JsonValue.Obj(
                    linkedMapOf("body" to JsonValue.Str("body $k"), "fields" to JsonValue.Arr(emptyList()), "template_id" to JsonValue.Null),
                ),
            ),
        )
        return id to Wrapper.make(Namespace.ITEM, record)
    }

    @Test fun moving_300_items_to_a_collection_is_one_commit_and_quick() {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val store = LocalStore.open(dir, key, SystemRandomSource(), null)
        try {
            val records = LinkedHashMap<String, JsonValue>()
            for (k in 0 until 300) note(k).let { (id, w) -> records[id] = w }
            records[CollectionStates.CATALOG_PREFIX + WORK] =
                CollectionStates.wrapper(CollectionStates.catalog(WORK, "Work", "", 1_700_000_000, 1_700_000_000))
            store.commit(StoreChange(0, records, emptyMap(), null))
            val before = store.load()
            val items = VaultItem.items(before)
            assertEquals(300, items.size)

            val started = System.nanoTime()
            val moved = ItemCollections.commitAll(store, items, setOf(WORK))
            val millis = (System.nanoTime() - started) / 1_000_000

            assertEquals(300, moved)
            val after = store.load()
            assertEquals(before.revision + 1, after.revision)
            assertEquals(300, CollectionCatalog.items(WORK, after).size)
            android.util.Log.i("BulkMoveTimingTest", "moved 300 items in $millis ms")
            assertTrue("moving 300 items took $millis ms", millis < LIMIT_MILLIS)
        } finally {
            store.close()
        }
    }

    private companion object {
        const val WORK = "f0000000-0000-4000-8000-000000000002"

        /** Generous: one commit of ~600 blobs on an emulator takes a few seconds at most. */
        const val LIMIT_MILLIS = 30_000L
    }
}
