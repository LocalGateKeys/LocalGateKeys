package app.localgatekeys.android.wear

import android.content.Context
import app.localgatekeys.android.codes.PinnedCode
import app.localgatekeys.android.codes.PinnedCodes
import app.localgatekeys.core.wear.WearCodes
import com.google.android.gms.tasks.Tasks
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.Wearable
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** The paired watches that run the LocalGateKeys tile, and sending to them. */
interface WearTransport {
    /** Node ids of nearby watches with [WearCodes.CAPABILITY_WATCH]; empty when there is none or no Play services. */
    fun watchNodes(): List<String>

    fun send(node: String, bytes: ByteArray)
}

/** The order of the last message sent (kept across restarts so a watch never sees it go back). */
interface WearSequenceStore {
    var last: Long
}

/**
 * Sub-plan 06: sends the pinned codes to the Wear OS tile. One per process ([app.localgatekeys.android.LgkApp.wearCodes]).
 *
 * What is sent: titles and the current codes with the time each stays valid; never a two-factor secret. While the vault
 * is open (before its auto-lock deadline) and something is pinned, the codes are sent again at every period boundary,
 * and every code's validity ends at the deadline at the latest. Anything else (locked, a fresh process without the
 * vault key, erased) sends a forget, which the watch always applies. Unpinning and deleting an item send the shorter
 * list at once (every message carries the whole state).
 *
 * Only nearby nodes (Bluetooth or Wi-Fi to the paired watch, never Google's cloud relay) that declare the watch
 * capability get anything, and only by MessageClient: nothing is stored as a DataItem, so nothing syncs.
 */
class WearCodesPublisher(
    private val codes: PinnedCodes,
    private val transport: WearTransport,
    private val sequence: WearSequenceStore,
    private val scope: CoroutineScope,
    /** The open vault's lock deadline (Unix seconds); null while locked. */
    private val lockDeadline: () -> Long?,
    private val lockImmediately: () -> Boolean,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) {
    private val mutex = Mutex()
    private var tick: Job? = null

    /** Sends the current state soon; any thread. */
    fun request() {
        scope.launch { refresh() }
    }

    suspend fun refresh(): Unit = mutex.withLock {
        val delayMillis = withContext(Dispatchers.IO) {
            val nodes = try { transport.watchNodes() } catch (e: Exception) { emptyList() }
            if (nodes.isEmpty()) return@withContext null // no watch: no timer; a watch's request starts it again
            val now = nowMillis()
            val deadline = lockDeadline()
            val shown = if (deadline != null && now / 1000 < deadline) codes.codes(now / 1000) else null
            val plan = plan(shown, deadline, now, lockImmediately())
            val seq = WearCodes.nextSequence(sequence.last, now)
            sequence.last = seq
            val bytes = WearCodes.encode(plan.message(seq))
            for (node in nodes) {
                try { transport.send(node, bytes) } catch (e: Exception) { /* out of reach: its codes expire there */ }
            }
            plan.nextDelayMillis
        }
        tick?.cancel()
        tick = delayMillis?.let { d ->
            scope.launch {
                delay(d)
                withContext(NonCancellable) { refresh() }
            }
        }
    }

    /** What to send and when to send again (null: not until something changes). */
    class Plan(val codes: List<WearCodes.Code>?, val immediately: Boolean, val nextDelayMillis: Long?, val sentAtMillis: Long) {
        fun message(seq: Long): WearCodes.Message =
            if (codes == null) WearCodes.Forget(seq, immediately) else WearCodes.Replace(seq, codes, sentAtMillis)
    }

    companion object {
        /**
         * [shown] null (vault locked or past its deadline) or with any unread pin: forget. Otherwise the codes, each
         * valid until its period ends or the vault's [deadline] (Unix seconds), whichever is first; the next send is
         * just after the earliest of those.
         */
        fun plan(shown: List<PinnedCode>?, deadline: Long?, nowMillis: Long, lockImmediately: Boolean): Plan {
            if (shown == null || deadline == null || shown.any { it.code == null }) return Plan(null, lockImmediately, null, nowMillis)
            val untilDeadline = deadline * 1000 - nowMillis
            if (untilDeadline <= 0) return Plan(null, lockImmediately, null, nowMillis)
            val sent = shown.take(WearCodes.MAX_CODES).map { p ->
                val code = p.code.orEmpty()
                val ms = if (code.isEmpty() || p.secondsRemaining <= 0) 0L else {
                    (p.secondsRemaining * 1000L - Math.floorMod(nowMillis, 1000L))
                        .coerceAtMost(untilDeadline).coerceAtMost(WearCodes.MAX_VALID_MILLIS)
                }
                WearCodes.Code(p.title, if (ms > 0) code else "", ms)
            }
            if (sent.isEmpty()) return Plan(sent, lockImmediately, null, nowMillis)
            val earliest = sent.map { it.millisRemaining }.filter { it > 0 }.minOrNull() ?: untilDeadline
            return Plan(sent, lockImmediately, earliest.coerceAtMost(untilDeadline) + 100, nowMillis)
        }
    }
}

/** Play services' Data Layer: capability lookup and MessageClient, nearby nodes only. Blocking: call off the main thread. */
class DataLayerTransport(context: Context) : WearTransport {
    private val app = context.applicationContext

    override fun watchNodes(): List<String> {
        val info = Tasks.await(
            Wearable.getCapabilityClient(app).getCapability(WearCodes.CAPABILITY_WATCH, CapabilityClient.FILTER_REACHABLE),
            TIMEOUT_SECONDS, TimeUnit.SECONDS,
        )
        return info.nodes.filter { it.isNearby }.map { it.id }
    }

    override fun send(node: String, bytes: ByteArray) {
        Tasks.await(Wearable.getMessageClient(app).sendMessage(node, WearCodes.PATH_CODES, bytes), TIMEOUT_SECONDS, TimeUnit.SECONDS)
    }

    private companion object {
        const val TIMEOUT_SECONDS = 5L
    }
}

/** [WearSequenceStore] in the app's private, non-backed-up preferences. */
class PrefsSequenceStore(context: Context) : WearSequenceStore {
    private val prefs = context.applicationContext.getSharedPreferences("wear-codes", Context.MODE_PRIVATE)
    override var last: Long
        get() = prefs.getLong("seq", 0L)
        set(v) { prefs.edit().putLong("seq", v).apply() }
}
