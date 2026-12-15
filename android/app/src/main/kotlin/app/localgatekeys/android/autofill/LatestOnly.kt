package app.localgatekeys.android.autofill

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Runs [work] for the newest value only. A caller that arrives while another caller is running [work] leaves its value
 * and returns at once; the running caller picks up the newest value when it finishes, and older ones are dropped.
 *
 * The fill index rebuild after every list load used this pattern's opposite: each load launched its own rebuild, and
 * every one waiting for the store's lock held a whole vault snapshot. With 20,000 items a few loads in a row (import,
 * sync, Pro update) kept several snapshots alive at once and the app ran out of memory (pending check 2026-11-20).
 */
class LatestOnly<T : Any>(private val work: (T) -> Unit) {
    private val pending = AtomicReference<T?>(null)
    private val running = AtomicBoolean(false)

    fun submit(value: T) {
        pending.set(value)
        while (running.compareAndSet(false, true)) {
            try {
                while (true) work(pending.getAndSet(null) ?: break)
            } finally {
                running.set(false)
            }
            // A value set after the last check but before `running` was cleared is drained by this caller.
            if (pending.get() == null) return
        }
    }
}
