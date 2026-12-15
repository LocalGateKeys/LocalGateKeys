package app.localgatekeys.android.autofill

import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LatestOnlyTest {
    @Test fun a_single_caller_runs_its_value() {
        val seen = mutableListOf<Int>()
        LatestOnly<Int> { seen.add(it) }.submit(1)
        assertEquals(listOf(1), seen)
    }

    /** Values submitted while the work runs are not queued: only the newest runs next, and no caller waits holding one. */
    @Test fun callers_during_a_run_return_at_once_and_only_the_newest_runs_next() {
        val seen = Collections.synchronizedList(mutableListOf<Int>())
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val latest = LatestOnly<Int> { v ->
            seen.add(v)
            if (v == 1) {
                started.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val first = thread { latest.submit(1) }
        assertTrue(started.await(5, TimeUnit.SECONDS))
        for (v in 2..5) {
            val t = thread { latest.submit(v) }
            t.join(2_000)
            assertTrue("caller $v returned without waiting", !t.isAlive)
        }
        release.countDown()
        first.join(5_000)
        assertEquals(listOf(1, 5), seen.toList())
    }
}
