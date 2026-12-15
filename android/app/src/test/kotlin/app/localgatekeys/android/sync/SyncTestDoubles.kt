package app.localgatekeys.android.sync

import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.lan.LanEndpoint
import app.localgatekeys.core.lan.LanExchange
import app.localgatekeys.core.lan.LanPublish
import app.localgatekeys.core.lan.PairingOffer
import app.localgatekeys.core.lan.PinnedPeer
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.FolderAccess
import app.localgatekeys.core.sync.FolderAccessException
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import java.io.File
import kotlinx.coroutines.CompletableDeferred

// Ports of the fakes in ios/LocalGateKeysTests/SyncCoordinatorTests.swift and TestDoubles.swift.

/** The desktop's tests/vectors/sync (tests fail, never skip, when missing). */
object SyncVectors {
    val root: File = File(checkNotNull(System.getProperty("lgk.repoRoot")) { "lgk.repoRoot not set" }, "tests/vectors/sync")
        .also { check(it.isDirectory) { "vectors missing: $it" } }

    fun data(name: String): ByteArray = File(root, name).also { check(it.isFile) { "vector missing: $it" } }.readBytes()

    fun json(name: String): Map<String, JsonValue> = (CanonicalJson.parse(data(name)) as JsonValue.Obj).fields

    fun obj(v: JsonValue?): Map<String, JsonValue> = (v as? JsonValue.Obj)?.fields ?: emptyMap()

    fun str(v: JsonValue?): String = (v as? JsonValue.Str)?.v ?: ""

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    fun identity(who: String): DeviceIdentity {
        val p = obj(obj(obj(json("identities.json")["devices"])[who])["private"])
        return DeviceIdentity(str(p["device_id"]), Base64Std.decodeStrict(str(p["signing_private"])), Base64Std.decodeStrict(str(p["exchange_private"])))
    }

    fun qrText(): String = String(data("lan/qr_payload.txt"), Charsets.UTF_8)

    fun lanNow(): Long = (json("lan/expected_lan.json")["now"] as JsonValue.Int).v

    fun lanGroupKey(): GroupKey {
        val lan = json("lan/expected_lan.json")
        val offer = PairingOffer.parseQr(qrText())
        return GroupKey(offer.groupId, 1, hex(str(obj(lan["reply_no_endpoint"])["key_hex"])))
    }

    const val PASSWORD = "correct horse battery staple 42"

    /**
     * The name B announces in the vector enrollment: `lan/enroll_reply_no_endpoint.bin` is bound to it, so a QR join
     * with any other name fails to open the reply (scripts/make_sync_vectors.py; Swift `vectorDeviceName`).
     */
    const val DEVICE_NAME = "Alex’s iPhone é"
}

/** In-memory folder: path -> bytes; directories exist when a file lies under them. [onRead] runs before each read. */
class MemoryFolder : FolderAccess {
    val files = LinkedHashMap<String, ByteArray>()
    @Volatile var onRead: ((String) -> Unit)? = null

    @Synchronized fun snapshot(): Map<String, List<Byte>> = files.mapValues { it.value.toList() }

    @Synchronized fun put(path: String, data: ByteArray) { files[path] = data }

    @Synchronized fun get(path: String): ByteArray? = files[path]

    override fun list(dir: String): List<String> = synchronized(this) {
        val prefix = "$dir/"
        val names = files.keys.filter { it.startsWith(prefix) }.map { it.substring(prefix.length) }.filter { !it.contains("/") }
        if (names.isEmpty() && !exists(dir)) throw FolderAccessException(FolderAccessException.Kind.NOT_FOUND, dir)
        names
    }

    override fun read(path: String, limit: Int): ByteArray {
        onRead?.invoke(path)
        synchronized(this) {
            val d = files[path] ?: throw FolderAccessException(FolderAccessException.Kind.NOT_FOUND, path)
            return d.copyOf(minOf(limit, d.size))
        }
    }

    /** Called before every write; a test throws from it to make the folder refuse that write. */
    @Volatile var onWrite: ((String) -> Unit)? = null

    override fun writeAtomic(path: String, data: ByteArray) {
        onWrite?.invoke(path)
        synchronized(this) { files[path] = data.copyOf() }
    }

    @Synchronized override fun remove(path: String) {
        files.remove(path) ?: throw FolderAccessException(FolderAccessException.Kind.NOT_FOUND, path)
    }

    @Synchronized override fun exists(path: String): Boolean = files.containsKey(path) || files.keys.any { it.startsWith("$path/") }
}

/**
 * Every folder URI opens [folder]; [opened] records the URIs. A URI in [revoked] has lost its permission: it is not
 * available and does not open. [kept] records every [keepOnly] call (the permission that stays; null: none).
 */
class FakeFolders(val folder: MemoryFolder) : FolderOpening {
    val opened: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())
    val revoked: MutableSet<String> = java.util.Collections.synchronizedSet(HashSet())
    val kept: MutableList<String?> = java.util.Collections.synchronizedList(ArrayList())
    override fun open(uri: String): FolderAccess {
        opened.add(uri)
        if (uri in revoked) throw FolderAccessException(FolderAccessException.Kind.IO, "the chosen folder is no longer available")
        return folder
    }

    override fun isAvailable(uri: String): Boolean = uri !in revoked

    override fun keepOnly(uri: String?) {
        kept.add(uri)
    }

    /** Every [keepOnlyAll] call (the personal folder and the shared collections' folders kept). */
    val keptAll: MutableList<Set<String>> = java.util.Collections.synchronizedList(ArrayList())

    override fun keepOnlyAll(uris: Set<String>) {
        keptAll.add(uris)
    }
}

/**
 * Fake Wi-Fi transport. [exchange] answers view exchanges; while [gated] each exchange blocks (interruptibly) until
 * [release], so overlapping runs would show in [maxConcurrent].
 */
class FakeLan : LanTransporting {
    private val lock = Object()
    @Volatile var exchange: (List<ItemState>) -> List<ItemState> = { emptyList() }
    @Volatile var enrollReply: (ByteArray) -> ByteArray = { throw LanSocketException("refused") }
    /** Runs before [enrollReply] (a dial still in flight). */
    @Volatile var enrollHold: (() -> Unit)? = null
    /** Reports the dial as connected before [enrollHold]. */
    @Volatile var connectsBeforeHold = false
    @Volatile var exchanges = 0; private set
    @Volatile var enrolls = 0; private set
    @Volatile var maxConcurrent = 0; private set
    private var active = 0
    private var waiters = 0
    val sent = ArrayList<List<ItemState>>()

    /** The peer's `features` answer (sub-plan 07): true reads collections, false older, null no answer (the default). */
    @Volatile var features: Boolean? = null
    /** How often a `features` message was sent, and the order of the exchange's steps. */
    @Volatile var featureAsks = 0; private set
    /**
     * Removal v2: the report that ends the exchange before the view (no view is exchanged), the issues the pre-view
     * merge reports ([app.localgatekeys.core.lan.LanRemovalSession.preIssues]), and a hook run inside the exchange with
     * the session it got.
     */
    @Volatile var ended: app.localgatekeys.core.sync.RunReport? = null
    @Volatile var preIssues: List<app.localgatekeys.core.sync.SyncIssue> = emptyList()
    @Volatile var during: ((app.localgatekeys.core.lan.LanRemovalSession?) -> Unit)? = null
    /** How often the heir probe and the name exchange ran (both answer nothing, as the defaults). */
    var heirProbes = 0; private set
    var nameExchanges = 0; private set

    override fun probeHeir(peer: PinnedPeer, identity: DeviceIdentity, groupKey: GroupKey): Boolean? {
        synchronized(lock) { heirProbes++ }
        return null
    }

    override fun exchangeName(name: String, peer: PinnedPeer, identity: DeviceIdentity, groupKey: GroupKey): String? {
        synchronized(lock) { nameExchanges++ }
        return null
    }

    override fun exchangeWitnessing(
        peer: PinnedPeer,
        identity: DeviceIdentity,
        groupKey: GroupKey,
        localStates: List<ItemState>,
        ownCounter: Long,
        publish: LanPublish?,
        askFeatures: Boolean,
        removal: app.localgatekeys.core.lan.LanRemovalSession?,
        onMoved: (LanEndpoint) -> Unit,
    ): LanExchange {
        // As `LanClient.exchange`: with a removal session, `features` and `removals` go before the view.
        val learned = if (askFeatures) synchronized(lock) { featureAsks++; features } else null
        removal?.preIssues = preIssues
        ended?.let { return LanExchange(emptyList(), collections = learned, ended = it.copy(issues = preIssues + it.issues)) }
        val states = exchangeViewsFindingHost(peer, identity, groupKey, localStates, ownCounter, onMoved)
        during?.invoke(removal)
        return LanExchange(states, collections = learned)
    }
    var gated = false
        set(v) = synchronized(lock) { field = v }

    override fun exchangeViews(
        peer: PinnedPeer, identity: DeviceIdentity, groupKey: GroupKey, localStates: List<ItemState>, ownCounter: Long,
    ): List<ItemState> {
        synchronized(lock) {
            exchanges++; active++; maxConcurrent = maxOf(maxConcurrent, active); sent.add(localStates)
        }
        try {
            synchronized(lock) {
                if (gated) {
                    waiters++
                    try {
                        while (gated) lock.wait()
                    } finally {
                        waiters--
                    }
                }
            }
            return exchange(localStates)
        } finally {
            synchronized(lock) { active-- }
        }
    }

    override fun enroll(endpoint: LanEndpoint, request: ByteArray, onConnected: () -> Unit): ByteArray =
        enroll(endpoint, request, onConnected) {}

    /** Frames the inviter sends before its reply (LAN sync v3: the reveal); each goes to onInterim in order. */
    @Volatile var enrollInterims: (ByteArray) -> List<ByteArray> = { emptyList() }

    override fun enroll(endpoint: LanEndpoint, request: ByteArray, onConnected: () -> Unit, onInterim: (ByteArray) -> Unit): ByteArray {
        synchronized(lock) { enrolls++ }
        if (connectsBeforeHold) onConnected()
        enrollHold?.invoke()
        enrollInterims(request).forEach(onInterim)
        return enrollReply(request)
    }

    val waiting: Int get() = synchronized(lock) { waiters }

    fun release() = synchronized(lock) {
        gated = false
        lock.notifyAll()
    }
}

class CountingAutoFill : AutoFillIdentityRefreshing {
    @Volatile var calls = 0; private set
    override suspend fun syncDidFinish(store: ItemStore) { synchronized(this) { calls++ } }
}

/** Holds every publish until [release], and records overlapping publishes. */
class GatedAutoFill : AutoFillIdentityRefreshing {
    private val released = CompletableDeferred<Unit>()
    var calls = 0; private set
    @Volatile var maxConcurrent = 0; private set
    var waiting = 0; private set
    private var active = 0

    override suspend fun syncDidFinish(store: ItemStore) {
        synchronized(this) { calls++; active++; maxConcurrent = maxOf(maxConcurrent, active); waiting++ }
        try {
            released.await()
        } finally {
            synchronized(this) { active--; waiting-- }
        }
    }

    fun release() { released.complete(Unit) }
}

/** An [ItemStore] safe to touch from the coordinator's background work; counts loads and commits. */
class LockedStore(s: StoreSnapshot = StoreSnapshot()) : ItemStore {
    private var snap = s
    @Volatile var commits = 0; private set
    @Volatile var loads = 0; private set
    val snapshot: StoreSnapshot get() = synchronized(this) { snap }

    /** Runs inside each load (tests use it to lock at a chosen moment). */
    @Volatile var onLoad: (() -> Unit)? = null

    /**
     * [onLoad] runs after the snapshot is taken (a held load returns what it read before it was held) and outside the
     * store's monitor, so a held load never blocks other readers or commits.
     */
    override fun load(): StoreSnapshot {
        val s = synchronized(this) { loads++; snap }
        onLoad?.invoke()
        return s
    }

    @Synchronized override fun commit(change: StoreChange) {
        check(change.baseRevision == snap.revision) { "stale: ${change.baseRevision} != ${snap.revision}" }
        // The share groups and the collections marker are kept unless a commit sets them, as `LocalStore` does (sub-plan 07).
        val shares = when (val sh = change.shares) {
            StoreChange.Shares.Keep -> snap.shares
            is StoreChange.Shares.Replace -> sh.value
        }
        snap = StoreSnapshot(change.records, change.meta, change.sync, snap.revision + 1, shares, change.collectionsMigrated ?: snap.collectionsMigrated)
        commits++
    }
}

/** Records sleeps; returns at once (no real waiting). */
class NoSleep {
    val slept: MutableList<Long> = java.util.Collections.synchronizedList(ArrayList())
    val fn: suspend (Long) -> Unit = { slept.add(it) }
}

/** A gate a blocking fake waits on until the test opens it. Uninterruptible: cancelling the caller does not open it. */
class AsyncGate {
    private val lock = Object()
    private var open = false
    var waiting = 0; private set

    fun await() {
        var interrupted = false
        synchronized(lock) {
            waiting++
            while (!open) {
                try { lock.wait() } catch (_: InterruptedException) { interrupted = true }
            }
            waiting--
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    fun open() = synchronized(lock) { open = true; lock.notifyAll() }
}

fun noteRecord(i: Int, title: String = "Note"): Pair<String, JsonValue> {
    val id = "00000000-0000-4000-8000-%012d".format(i)
    val r = JsonValue.Obj(
        mapOf(
            "id" to JsonValue.Str(id), "kind" to JsonValue.Str("note"), "title" to JsonValue.Str("$title $i"),
            "created_at" to JsonValue.Int(1_700_000_000), "updated_at" to JsonValue.Int(1_700_000_000L + i),
            "favorite" to JsonValue.Bool(false), "tags" to JsonValue.Arr(emptyList()),
            "payload" to JsonValue.Obj(
                mapOf("body" to JsonValue.Str("body $i"), "fields" to JsonValue.Arr(emptyList()), "template_id" to JsonValue.Null),
            ),
        ),
    )
    return id to Wrapper.make(Namespace.ITEM, Normalise.normalForm(Namespace.ITEM, r))
}

/** The states device [device] would publish for [records]. */
fun peerStates(records: Map<String, JsonValue>, device: String, now: Long): List<ItemState> =
    SyncMeta.localView(records, emptyMap(), device, now).states.values.sortedBy { it.itemId }
