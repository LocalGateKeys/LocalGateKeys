package app.localgatekeys.android.vault

import android.util.Log
import app.localgatekeys.android.pro.ItemLimit
import app.localgatekeys.android.pro.LicenseKeys
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.core.engine.FieldMerge
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonException
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.lan.DeviceIdentityException
import app.localgatekeys.core.lan.LanPeer
import app.localgatekeys.core.primitives.Base64Exception
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.CryptoBoxException
import app.localgatekeys.core.primitives.Identifier
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.Scalars
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncBases
import app.localgatekeys.core.sync.SyncGroupState
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * The encrypted item store in `filesDir/Vault` (core [ItemStore]); a port of `ios/AppShared/LocalStore.swift`.
 *
 * Layout of the directory:
 * - `CURRENT`: the committed revision as ASCII decimal plus a newline. It is the only commit point.
 * - `g<rev>/state.blob`: sealed state (revision, item index id -> file, sync meta, sync group state).
 * - `g<rev>/i<n>.blob`: one sealed blob per record (its synced wrapper), records in id order.
 * - `.lock`: the `FileChannel.lock()` target serializing writers across processes.
 *
 * Every blob is `nonce(12) || AES-256-GCM(ciphertext || tag)` under the 32-byte local key; the AAD binds a
 * blob to its revision (and item id), so blobs cannot be swapped between generations or items.
 *
 * Commit: write a full new generation into `tmp-<uuid>/` (each file fsynced, then the directory), rename it to
 * `g<rev+1>`, fsync the vault directory, then write `CURRENT` through a temp file, fsync, atomic rename and a
 * directory fsync. A crash at any point before the last rename leaves the previous revision current and
 * readable; stray `tmp-*` and newer `g*` entries are removed by the next commit. The previous generation is
 * kept one commit longer so a reader racing a commit still finds its files; a reader that loses that race
 * retries from `CURRENT`, up to three reads in all (see [load]).
 *
 * Locking: an in-process lock (per canonical directory, so two instances in one process serialize too) and
 * then a file lock. The file lock is held only while the generation is written; the settings hint, which is
 * app code, runs after both locks are released.
 *
 * Android notes: there are no per-file protection classes here, and no per-file backup exclusion API: the
 * manifest sets `allowBackup="false"` and excludes every domain from cloud backup and device transfer, which
 * keeps the vault out of any backup (the iPhone's `excludeFromBackup` has no counterpart). File modes come
 * from the app's private data directory.
 *
 * The local key is copied in, kept only for the life of the instance ([close] zeroes it) and never logged.
 */
class LocalStore private constructor(
    val directory: File,
    localKey: ByteArray,
    private val random: RandomSource,
    private val settings: AppSettings?,
    private val dirSync: (File) -> Unit,
) : ItemStore, AutoCloseable {
    private val key: ByteArray = localKey.copyOf()
    private val lock: Any = locks.computeIfAbsent(lockKey(directory)) { Any() }

    @Volatile private var closed = false

    /** Set by [beginClose] without the lock: every later read and write (and a running commit, before CURRENT) refuses. */
    @Volatile private var closing = false

    /** Test seam: called after a generation's state blob was read, before its item blobs are. */
    internal var afterStateRead: ((Long) -> Unit)? = null

    /** Test seam: the reads and stats that decide absence versus failure. */
    internal var fs: StoreFs = NioStoreFs

    /** Test seam: called with the synced `CURRENT` temp file just before it is renamed over `CURRENT`. */
    internal var beforeCurrentRename: ((File) -> Unit)? = null

    /** Test seam: called after the new generation is renamed into place, before `CURRENT` is written. */
    internal var beforeCurrentWrite: (() -> Unit)? = null

    /** Test seam: Unix seconds for the sync base store's capture ([SyncBases.capture], `at` of its entries). */
    internal var clock: () -> Long = { System.currentTimeMillis() / 1000 }

    /**
     * Called after every durable commit (an edit or a sync run), outside the store lock, with nothing from the
     * snapshot: the pinned-codes widget re-reads the store and prunes its pins. Best effort: a failure is ignored.
     */
    @Volatile var onCommit: (() -> Unit)? = null

    /**
     * Item history (feature pack 2026-11-15, contract section 1.3): called after every durable commit, outside the
     * store lock, with the records before and after (id -> synced wrapper). A failure never undoes or blocks the commit.
     */
    @Volatile var onHistory: ((before: Map<String, JsonValue>, after: Map<String, JsonValue>) -> Unit)? = null

    /** The records [write] replaced, for [onHistory] (read under [lock] right after the write). */
    private var replacedRecords: Map<String, JsonValue> = emptyMap()

    init {
        try {
            if (!directory.isDirectory && !directory.mkdirs() && !directory.isDirectory) {
                throw LocalStoreException(LocalStoreException.Kind.IO, "create directory")
            }
        } catch (e: SecurityException) {
            throw LocalStoreException(LocalStoreException.Kind.IO, "create directory")
        }
    }

    /**
     * Zeroes the key copy; the store is unusable afterwards. Takes the same lock as [load] and [commit], so it
     * waits for a running one to finish: no blob is ever sealed or opened with a zeroed key.
     */
    override fun close() {
        // Called from inside a load or commit on this thread (a callback): zeroing the key now would corrupt it.
        check(!Thread.holdsLock(lock)) { "close() inside a store operation" }
        synchronized(lock) {
            closed = true
            cached = null; cachedFiles = null
            key.fill(0)
        }
    }

    /**
     * Shuts the write gate at once without waiting for the store lock (the app locked): a commit not yet started
     * refuses, and one in flight stops at its next seal or before writing `CURRENT`, so its generation never becomes
     * visible (the stray `g<rev>` is removed by the next commit). Call [close] afterwards, off the main thread.
     */
    fun beginClose() {
        closing = true
    }

    private fun checkOpen() {
        if (closed || closing) throw LocalStoreException(LocalStoreException.Kind.BAD_LOCAL_KEY, "closed")
    }

    // MARK: ItemStore

    /**
     * Reads the generation CURRENT names. A commit racing this read may move CURRENT and prune the generation
     * being read (a missing `state.blob` or `i<n>.blob`, or no generation left). Only in that case, when CURRENT
     * has moved past the revision being read, the read re-resolves CURRENT and retries (at most
     * [MAX_READ_ATTEMPTS] reads). If CURRENT has not moved the error is thrown as is: a file missing from the
     * current generation is damage or tampering, never retried away.
     */
    override fun load(): StoreSnapshot = synchronized(lock) { loadLocked() }

    private fun loadLocked(): StoreSnapshot {
        checkOpen()
        var attempt = 1
        while (true) {
            val current = currentRevision()
            if (current == 0L) return StoreSnapshot()
            try {
                return visibleSnapshot(current)
            } catch (e: LocalStoreException) {
                if (attempt >= MAX_READ_ATTEMPTS || !isMissingFile(e) || currentRevision() == current) throw e
                attempt++
            }
        }
    }

    private fun isMissingFile(e: LocalStoreException): Boolean = when (e.kind) {
        LocalStoreException.Kind.IO -> e.detail.startsWith("missing ")
        LocalStoreException.Kind.CORRUPT -> e.detail.startsWith("no generation")
        else -> false
    }

    /**
     * The generation CURRENT names. Only when that generation (or its state blob) is absent from disk, i.e. it
     * never got there before a power loss, does this fall back to the newest older generation. Any other failure
     * (I/O, authentication, corrupt data) throws: tampering or damage is reported, never silently rolled back,
     * and [commit] refuses to run on top of it.
     */
    /**
     * The last snapshot read or written, by revision (under [lock]). Every reader of the open vault (the list, the
     * trash, the fill index, sync, Pro...) gets this one immutable snapshot instead of decrypting and parsing its own
     * copy: a 20,000-item vault is about 60 MB as a JSON tree, and a few copies at once ran the app out of memory.
     * Dropped on [close]. A new store instance (every unlock) reads the files again.
     */
    private var cached: StoreSnapshot? = null

    /** The cached generation's files as read (name, size, time): a change on disk (damage, tampering) reads again. */
    private var cachedFiles: List<Triple<String, Long, Long>>? = null

    private fun generationFiles(rev: Long): List<Triple<String, Long, Long>> =
        (generationDir(rev).listFiles() ?: emptyArray()).map { Triple(it.name, it.length(), it.lastModified()) }.sortedBy { it.first }

    private fun visibleSnapshot(current: Long): StoreSnapshot {
        cached?.let { if (it.revision == current && cachedFiles == generationFiles(current)) return it }
        cached = null; cachedFiles = null
        if (stateExists(current)) {
            val files = generationFiles(current)
            return read(current).also { if (it.revision == current && files == generationFiles(current)) { cached = it; cachedFiles = files } }
        }
        for (rev in generations().filter { it < current }.sortedDescending()) {
            if (stateExists(rev)) {
                // Never silent: the person is told the vault opened at an older save (an interrupted write, or the
                // newest generation's state file removed), so a rolled-back change can be checked and made again.
                return read(rev).also {
                    if (olderGenerationOf != current) {
                        olderGenerationOf = current
                        olderGenerationShown = true
                    }
                }
            }
        }
        throw LocalStoreException(LocalStoreException.Kind.CORRUPT, "no generation at or below $current")
    }

    /** Set when a read fell back to an older generation; [takeOlderGenerationNotice] reports it once (under [lock]). */
    private var olderGenerationShown = false

    /** The `CURRENT` revision whose fallback was already noted: every later read of it falls back the same way. */
    private var olderGenerationOf = 0L

    /**
     * True once after a read showed an older generation than `CURRENT` names (its `state.blob` was missing): the app
     * then tells the person that the vault opened at an earlier save. Later calls return false until a read falls
     * back below another `CURRENT`.
     */
    fun takeOlderGenerationNotice(): Boolean = synchronized(lock) {
        olderGenerationShown.also { olderGenerationShown = false }
    }

    /** Absent only when the file system says so; any other stat failure counts as present so [read] reports it. */
    private fun stateExists(rev: Long): Boolean = !fs.notExists(File(generationDir(rev), "state.blob").toPath())

    /**
     * Atomic and durable before it returns. The in-process lock and the file lock are held only while the
     * generation is written; the plan hint in [AppSettings] is published after both are released.
     */
    override fun commit(change: StoreChange) {
        var before: Map<String, JsonValue> = emptyMap()
        val committed = synchronized(lock) {
            checkOpen()
            try {
                withFileLock { write(change) }.also { before = replacedRecords }
            } finally {
                // Never kept past this commit: a refused one (stale, I/O) left the whole previous vault here.
                replacedRecords = emptyMap()
                cached = null; cachedFiles = null // the next load reads the new generation (and is shared again)
            }
        }
        publishLimitHint(committed)
        try {
            onHistory?.invoke(before, change.records)
        } catch (e: Exception) {
            // History is best effort (contract section 1.3): the commit stands.
        }
        try {
            onCommit?.invoke()
        } catch (e: RuntimeException) {
            // The commit itself succeeded; the next commit or unlock refreshes the widget.
        }
    }

    private fun write(change: StoreChange): StoreSnapshot {
        val current = currentRevision()
        // The revision readers actually see (CURRENT, or the fallback generation if it is missing).
        val seen = if (current == 0L) null else visibleSnapshot(current)
        replacedRecords = if (onHistory != null) seen?.records ?: emptyMap() else emptyMap()
        val visible = seen?.revision ?: 0L
        if (change.baseRevision != visible) {
            throw LocalStoreException(LocalStoreException.Kind.STALE, "expected ${change.baseRevision}, actual $visible")
        }
        // Share groups (sub-plan 07) are carried over unless this commit is about them.
        val shares = when (val s = change.shares) {
            StoreChange.Shares.Keep -> seen?.shares
            is StoreChange.Shares.Replace -> s.value
        }
        // The collections migration marker (sub-plan 07) is set by the migration commit only and kept by every other.
        val migrated = change.collectionsMigrated ?: (seen?.collectionsMigrated ?: false)
        // The sync base store (field merge, contract 2026-12-01): R1/R2 at every commit, then pruning. Only an
        // optimisation: a failure drops the store (today's merge), never the commit. With the feature off, none is kept.
        val bases = if (!FieldMerge.ENABLED) null else try {
            val start = when (val b = change.bases) {
                StoreChange.Bases.Keep -> seen?.bases
                is StoreChange.Bases.Replace -> b.value
            }
            SyncBases.capture(seen?.records ?: emptyMap(), seen?.meta ?: emptyMap(), change.records, change.meta, start, clock())
        } catch (e: Exception) {
            Log.w("LocalStore", "sync bases dropped: " + e.javaClass.simpleName)
            null
        }
        val rawSiblings = try {
            val start = when (val s = change.siblings) {
                StoreChange.Siblings.Keep -> seen?.siblings
                is StoreChange.Siblings.Replace -> s.value
            }
            app.localgatekeys.core.sync.SyncSiblings.capture(start, change.records, change.meta, clock())
        } catch (e: Exception) {
            Log.w("LocalStore", "sync siblings dropped: " + e.javaClass.simpleName)
            null
        }
        val rawShareSiblings = try {
            val scoped = change.shareSiblings ?: app.localgatekeys.core.sync.SyncSiblings.unchangedShares(
                seen?.shareSiblings ?: emptyMap(), seen?.records ?: emptyMap(), change.records, clock(),
            )
            if (scoped.isEmpty()) scoped else {
                val joined = app.localgatekeys.core.sync.ShareGroups.records(StoreSnapshot(shares = shares)).keys
                scoped.filterKeys { it in joined }
            }
        } catch (e: Exception) {
            Log.w("LocalStore", "share siblings dropped: " + e.javaClass.simpleName)
            emptyMap()
        }
        val (siblings, shareSiblings) = app.localgatekeys.core.sync.SyncSiblings.boundedStores(
            rawSiblings, rawShareSiblings, clock(),
        )
        val rev = current + 1
        val tmp = File(directory, "tmp-${UUID.randomUUID()}")
        val gen = generationDir(rev)
        var step = "create tmp"
        // The new generation is renamed into place before CURRENT names it. If the commit fails (or the app locks)
        // in between, that generation is removed again: CURRENT never named it, and a stray g1 next to a missing
        // CURRENT would read as damage.
        var generationRenamed = false
        var currentPublished = false
        fun abandon() {
            tmp.deleteRecursively()
            if (generationRenamed && !currentPublished) {
                gen.deleteRecursively()
                try {
                    dirSync(directory)
                } catch (e: IOException) {
                    // best effort: the next commit prunes newer generations as well
                }
            }
        }
        try {
            if (!tmp.mkdir()) throw IOException("mkdir")
            val index = ArrayList<JsonValue>()
            for ((n, id) in change.records.keys.sortedWith { a, b -> Scalars.compare(a, b) }.withIndex()) {
                val file = "i$n.blob"
                step = "write $file"
                val plain = CanonicalJson.encode(change.records.getValue(id), Dialect.UTF8)
                writeFileSynced(File(tmp, file), seal(plain, ITEM_AAD + "$rev|" + id))
                index.add(JsonValue.Obj(mapOf("id" to JsonValue.Str(id), "file" to JsonValue.Str(file))))
            }
            val fields = linkedMapOf<String, JsonValue>(
                "v" to JsonValue.Int(1),
                "revision" to JsonValue.Int(rev),
                "items" to JsonValue.Arr(index),
                "meta" to JsonValue.Obj(change.meta.mapValues { encodeMeta(it.value) }),
                "sync" to (change.sync?.let { encodeSync(it) } ?: JsonValue.Null),
            )
            // Share groups (sub-plan 07): written only when there are some, so a store without shares is unchanged.
            // Sealed with the rest of the state; never part of any backup or export.
            if (shares != null) fields["shares"] = shares
            // Written only once set, so a store that never migrated keeps its old shape.
            if (migrated) fields["collections_migrated"] = JsonValue.Bool(true)
            // Written only when there are some. Device-local: never part of any view, backup or export. An older build
            // ignores the key (and drops it at its next commit).
            if (bases != null) fields["sync_bases"] = bases
            if (siblings != null) fields["sync_siblings"] = siblings
            if (shareSiblings.isNotEmpty()) fields["share_sync_siblings"] = JsonValue.Obj(shareSiblings)
            val state = JsonValue.Obj(fields)
            step = "write state.blob"
            writeFileSynced(File(tmp, "state.blob"), seal(CanonicalJson.encode(state, Dialect.UTF8), STATE_AAD + "$rev"))
            step = "sync tmp"
            dirSync(tmp)
            step = "rename generation"
            if (gen.exists()) gen.deleteRecursively() // leftover of a crashed commit
            moveAtomically(tmp, gen)
            generationRenamed = true
            step = "sync directory"
            dirSync(directory)
            step = "write CURRENT"
            beforeCurrentWrite?.invoke()
            checkOpen()
            writeDurably("$rev\n".toByteArray(Charsets.US_ASCII), File(directory, "CURRENT")) { currentPublished = true }
        } catch (e: LocalStoreException) {
            abandon()
            throw e
        } catch (e: JsonException) {
            abandon()
            throw LocalStoreException(LocalStoreException.Kind.IO, "encode")
        } catch (e: IOException) {
            if (!currentPublished) {
                abandon()
                throw LocalStoreException(LocalStoreException.Kind.IO, step)
            }
            // Only the directory sync after the rename failed: CURRENT already names the new generation, so the
            // commit stands (reporting a failure would make the caller retry or undo a write that took place).
            Log.w("LocalStore", "directory sync after publish failed: " + e.javaClass.simpleName)
        } catch (e: RuntimeException) {
            if (!currentPublished) {
                abandon()
                throw LocalStoreException(LocalStoreException.Kind.IO, step)
            }
            Log.w("LocalStore", "directory sync after publish failed: " + e.javaClass.simpleName)
        }
        prune(rev - 1, rev)
        return StoreSnapshot(change.records, change.meta, change.sync, rev, shares, migrated, bases, siblings, shareSiblings)
    }

    /**
     * Best effort: a failed settings write never fails a commit that is already durable. The hint is only an
     * optimization for screens that check the free plan before the store is opened.
     */
    private fun publishLimitHint(snap: StoreSnapshot) {
        val hints = settings ?: return
        try {
            val full = !ItemLimit.allows(ItemLimit.Action.CREATE, snap, false) &&
                ItemLimit.validLicense(snap, LicenseKeys.production) == null
            hints.planFullRevision = if (full) snap.revision else null
        } catch (e: RuntimeException) {
            // Computing or writing the hint failed after a durable commit: the commit still succeeded. The hint
            // stays as it was and the next commit publishes again. Log the class only, never content.
            Log.w("LocalStore", "plan hint not published: " + e.javaClass.simpleName)
        }
    }

    // MARK: files

    private fun generationDir(rev: Long) = File(directory, "g$rev")

    private fun generations(): List<Long> =
        (directory.list() ?: emptyArray()).mapNotNull { generationNumber(it) }

    /**
     * 0 only when CURRENT does not exist and no generation exists. Any other read error, or a missing CURRENT
     * next to existing generations, throws, so a failed read is never taken for an empty vault (which the next
     * commit would overwrite).
     */
    private fun currentRevision(): Long {
        val file = File(directory, "CURRENT")
        val buf = ByteArray(32)
        val n = try {
            fs.newInputStream(file.toPath()).use { it.read(buf) }
        } catch (e: NoSuchFileException) {
            // Exactly "does not exist" (ENOENT); every other failure below is an I/O error, never an empty vault.
            if (generations().isNotEmpty()) {
                throw LocalStoreException(LocalStoreException.Kind.CORRUPT, "CURRENT missing but generations exist")
            }
            return 0L
        } catch (e: IOException) {
            throw LocalStoreException(LocalStoreException.Kind.IO, "CURRENT")
        }
        val rev = if (n > 0) String(buf, 0, n, Charsets.US_ASCII).trim().toLongOrNull() else null
        if (rev == null || rev <= 0) throw LocalStoreException(LocalStoreException.Kind.CORRUPT, "CURRENT")
        return rev
    }

    private fun readFile(f: File): ByteArray = try {
        fs.readAllBytes(f.toPath())
    } catch (e: NoSuchFileException) {
        throw LocalStoreException(LocalStoreException.Kind.IO, "missing ${f.name}")
    } catch (e: IOException) {
        throw LocalStoreException(LocalStoreException.Kind.IO, "read ${f.name}")
    }

    private fun read(rev: Long): StoreSnapshot {
        val gen = generationDir(rev)
        try {
            val state = CanonicalJson.parse(open(readFile(File(gen, "state.blob")), STATE_AAD + "$rev"))
            val o = (state as? JsonValue.Obj)?.fields ?: throw corrupt("state")
            val items = (o["items"] as? JsonValue.Arr)?.items
            val meta = (o["meta"] as? JsonValue.Obj)?.fields
            val sync = o["sync"]
            if (o["revision"] != JsonValue.Int(rev) || items == null || meta == null || sync == null) throw corrupt("state")
            afterStateRead?.invoke(rev)
            val records = LinkedHashMap<String, JsonValue>()
            for (entry in items) {
                val e = (entry as? JsonValue.Obj)?.fields ?: throw corrupt("index")
                val id = (e["id"] as? JsonValue.Str)?.v
                val file = (e["file"] as? JsonValue.Str)?.v
                if (id == null || file == null || file.contains('/') || file.contains('\\') || file == ".." || file == "." ||
                    file.contains('\u0000')
                ) {
                    throw corrupt("index")
                }
                val plain = open(readFile(File(gen, file)), ITEM_AAD + "$rev|" + id)
                records[id] = CanonicalJson.parse(plain)
            }
            // Share groups (sub-plan 07) stay raw here: `ShareGroups.records` decodes them strictly and fails closed.
            val shares = o["shares"]
            // The sync base store stays raw too: `SyncBases.load` reads it fail-soft (a damaged one only means no base).
            val bases = o["sync_bases"]
            val siblings = o["sync_siblings"]
            val (boundedSiblings, boundedShares) = app.localgatekeys.core.sync.SyncSiblings.boundedStores(
                siblings, (o["share_sync_siblings"] as? JsonValue.Obj)?.fields ?: emptyMap(), clock(),
            )
            return StoreSnapshot(
                records, meta.mapValues { decodeMeta(it.value) },
                if (sync == JsonValue.Null) null else decodeSync(sync), rev,
                if (shares == JsonValue.Null) null else shares,
                o["collections_migrated"] == JsonValue.Bool(true),
                if (bases == JsonValue.Null) null else bases,
                boundedSiblings, boundedShares,
            )
        } catch (e: JsonException) {
            throw corrupt("json")
        }
    }

    /** Writes a new file and flushes it to stable storage. */
    private fun writeFileSynced(f: File, bytes: ByteArray) {
        if (f.exists()) throw IOException("exists")
        FileOutputStream(f).use { out ->
            out.write(bytes)
            out.flush()
            out.fd.sync()
        }
    }

    private fun moveAtomically(from: File, to: File) {
        try {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE)
        } catch (e: AtomicMoveNotSupportedException) {
            throw IOException("atomic rename not supported")
        }
    }

    /** Temp file `.<name>.<uuid>.tmp` in the same directory, fsync, atomic rename over the target, directory fsync. */
    private fun writeDurably(bytes: ByteArray, target: File, renamed: () -> Unit = {}) {
        val dir = target.absoluteFile.parentFile
        val tmp = File(dir, ".${target.name}.${UUID.randomUUID()}.tmp")
        try {
            writeFileSynced(tmp, bytes)
            beforeCurrentRename?.invoke(tmp)
            checkOpen() // the app locked during the temp file's fsync: never publish
            try {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (e: AtomicMoveNotSupportedException) {
                throw IOException("atomic rename not supported")
            }
            renamed()
            dirSync(dir)
        } catch (e: Throwable) {
            tmp.delete()
            throw e
        }
    }

    /** Keeps [oldest]..[current]; drops `tmp-*`, newer generations and stray `CURRENT` temp files. */
    private fun prune(oldest: Long, current: Long) {
        for (name in directory.list() ?: return) {
            var drop = name.startsWith("tmp-") || (name.startsWith(".CURRENT.") && name.endsWith(".tmp"))
            val n = generationNumber(name)
            if (n != null) drop = n < oldest || n > current
            if (drop) File(directory, name).deleteRecursively()
        }
    }

    /** The in-process lock is already held; this takes the cross-process lock and releases it on return. */
    private fun <T> withFileLock(body: () -> T): T {
        val channel = try {
            FileChannel.open(File(directory, ".lock").toPath(), StandardOpenOption.CREATE, StandardOpenOption.WRITE)
        } catch (e: IOException) {
            throw LocalStoreException(LocalStoreException.Kind.IO, "lock")
        }
        channel.use {
            val fileLock = try {
                it.lock()
            } catch (e: IOException) {
                throw LocalStoreException(LocalStoreException.Kind.IO, "lock")
            } catch (e: java.nio.channels.OverlappingFileLockException) {
                throw LocalStoreException(LocalStoreException.Kind.IO, "lock")
            }
            try {
                return body()
            } finally {
                try {
                    fileLock.release()
                } catch (e: IOException) {
                    // closing the channel releases it
                }
            }
        }
    }

    // MARK: crypto

    private fun seal(plain: ByteArray, aad: String): ByteArray {
        checkOpen()
        val nonce = random.bytes(NONCE_BYTES)
        return nonce + CryptoBox.sealGcm(key, nonce, plain, aad.toByteArray(Charsets.UTF_8))
    }

    private fun open(blob: ByteArray, aad: String): ByteArray {
        if (blob.size < MIN_BLOB) throw corrupt("blob")
        return try {
            CryptoBox.openGcm(key, blob.copyOfRange(0, NONCE_BYTES), blob.copyOfRange(NONCE_BYTES, blob.size), aad.toByteArray(Charsets.UTF_8))
        } catch (e: CryptoBoxException) {
            throw corrupt("authentication")
        }
    }

    companion object {
        private val locks = ConcurrentHashMap<String, Any>()
        private const val STATE_AAD = "localgatekeys|local-state|v1|"
        private const val ITEM_AAD = "localgatekeys|local-item|v1|"
        private const val NONCE_BYTES = 12
        private const val MIN_BLOB = 28
        internal const val MAX_READ_ATTEMPTS = 3
        private const val SET_ASIDE_MARKER = "-unreadable-"

        private fun lockKey(dir: File): String = try {
            dir.canonicalPath
        } catch (e: IOException) {
            dir.absoluteFile.normalize().path
        }

        private fun corrupt(what: String) = LocalStoreException(LocalStoreException.Kind.CORRUPT, what)

        /**
         * Opens (creating the directory if needed) the store at [dir] with the 32-byte local key, which the caller
         * obtains from the unlock layer. [settings] receives the plan hint after each commit (null: none).
         * Throws [LocalStoreException] `BAD_LOCAL_KEY` when the key is not 32 bytes.
         */
        fun open(dir: File, localKey: ByteArray?, random: RandomSource, settings: AppSettings?): LocalStore =
            openForTest(dir, localKey, random, settings, ::syncDirectory)

        internal fun openForTest(
            dir: File,
            localKey: ByteArray?,
            random: RandomSource,
            settings: AppSettings?,
            dirSync: (File) -> Unit,
        ): LocalStore {
            // Never creates a key and never touches the directory when there is none (the extension rule).
            if (localKey == null) throw LocalStoreException(LocalStoreException.Kind.NO_LOCAL_KEY)
            if (localKey.size != 32) throw LocalStoreException(LocalStoreException.Kind.BAD_LOCAL_KEY, "key length")
            return LocalStore(dir, localKey, random, settings, dirSync)
        }

        /** What the first-run / unlock layer does next; see [bootstrap]. */
        enum class BootstrapAction { FIRST_RUN, OPEN, VAULT_WITHOUT_KEY }

        /**
         * Pure decision for the unlock layer; it creates and overwrites nothing. Deletes set-aside copies of
         * [dir] first (best effort). [OPEN]: the wrapped key exists. [VAULT_WITHOUT_KEY]: store files exist but
         * the key does not (a restored copy; offer Start fresh, never make a new key over them). [FIRST_RUN]:
         * neither; a directory holding only `.lock` counts as empty.
         */
        fun bootstrap(dir: File, wrappedKeyExists: Boolean): BootstrapAction {
            removeSetAside(dir)
            return when {
                wrappedKeyExists -> BootstrapAction.OPEN
                hasStoreFiles(dir) -> BootstrapAction.VAULT_WITHOUT_KEY
                else -> BootstrapAction.FIRST_RUN
            }
        }

        /**
         * The committed revision from the plain `CURRENT` file, readable without the key (screens check it
         * against `AppSettings.planFullRevision` before unlocking). Null when absent or unreadable.
         */
        fun committedRevision(dir: File): Long? = try {
            String(File(dir, "CURRENT").readBytes(), Charsets.US_ASCII).trim().toLongOrNull()
        } catch (e: IOException) {
            null
        } catch (e: SecurityException) {
            null
        }

        /** True when [dir] holds a committed store: `CURRENT` or a `g<rev>` generation. */
        fun hasStoreFiles(dir: File): Boolean =
            (dir.list() ?: return false).any { it == "CURRENT" || generationNumber(it) != null }

        /**
         * Renames [dir] to `<name>-unreadable-<now>` (or `-<now>-<n>`) next to it (Start fresh, when it cannot be
         * deleted). Nothing reads it again; [removeSetAside] deletes it later.
         */
        fun setAside(dir: File, now: Long) {
            val parent = dir.absoluteFile.parentFile ?: throw LocalStoreException(LocalStoreException.Kind.IO, "set aside")
            var target = File(parent, dir.name + SET_ASIDE_MARKER + now)
            var n = 1
            while (target.exists()) {
                target = File(parent, dir.name + SET_ASIDE_MARKER + now + "-" + n)
                n++
            }
            try {
                Files.move(dir.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
            } catch (e: IOException) {
                throw LocalStoreException(LocalStoreException.Kind.IO, "set aside")
            }
        }

        /** Best effort: deletes the set-aside copies of [nextTo] (`<name>-unreadable-*`). Errors are ignored. */
        fun removeSetAside(nextTo: File) {
            val parent = nextTo.absoluteFile.parentFile ?: return
            val prefix = nextTo.name + SET_ASIDE_MARKER
            for (name in parent.list() ?: return) {
                if (name.startsWith(prefix)) File(parent, name).deleteRecursively()
            }
        }

        /** `g<digits>` to its number; anything else (`gx`, `g`, `tmp-*`) is not a generation. */
        private fun generationNumber(name: String): Long? =
            if (name.length > 1 && name[0] == 'g' && name.drop(1).all { it in '0'..'9' }) name.drop(1).toLongOrNull() else null

        // MARK: state encoding (CanonicalJson, never another JSON library)

        private fun optStr(s: String?): JsonValue = if (s == null) JsonValue.Null else JsonValue.Str(s)
        private fun optInt(n: Long?): JsonValue = if (n == null) JsonValue.Null else JsonValue.Int(n)
        private fun ints(d: Map<String, Long>): JsonValue = JsonValue.Obj(d.mapValues { JsonValue.Int(it.value) })
        private fun b64(b: ByteArray): JsonValue = JsonValue.Str(Base64Std.encode(b))

        internal fun encodeMeta(m: SyncMeta): JsonValue = JsonValue.Obj(
            mapOf(
                "digest" to optStr(m.digest), "body" to optStr(m.body), "updated_at" to optInt(m.updatedAt),
                "vv" to ints(m.vv), "deleted" to JsonValue.Bool(m.deleted), "deleted_at" to optInt(m.deletedAt),
            ),
        )

        internal fun encodeSync(s: SyncGroupState): JsonValue = JsonValue.Obj(
            linkedMapOf(
                "group_id" to JsonValue.Str(s.groupId), "epoch" to JsonValue.Int(s.epoch), "key" to b64(s.key),
                "device_id" to JsonValue.Str(s.identity.deviceId), "signing" to b64(s.identity.signingPrivateKey),
                "exchange" to b64(s.identity.exchangePrivateKey), "install_id" to JsonValue.Str(s.installId),
                "has_folder" to JsonValue.Bool(s.hasFolder), "last_seen" to ints(s.lastSeen),
                "peer_digests" to JsonValue.Obj(s.peerDigests.mapValues { JsonValue.Str(it.value) }),
                "members_epoch" to JsonValue.Int(s.membersEpoch),
                "members" to JsonValue.Arr(s.members.map { JsonValue.Str(it) }),
                "keyring" to (s.keyring?.let { b64(it) } ?: JsonValue.Null), "own_counter" to JsonValue.Int(s.ownCounter),
                // Pinned view signing keys (audit M-7), the iPhone's LocalStore JSON.
                "view_signers" to JsonValue.Obj(s.viewSigners.mapValues { JsonValue.Str(it.value) }),
            ).also { o ->
                // Rollback witnesses (2026-10-29, desktop `SyncGroupState`): written only when not default.
                if (s.peerGenerations.isNotEmpty()) o["peer_generations"] = ints(s.peerGenerations)
                if (s.rollbackSuspected != 0L) o["rollback_suspected"] = JsonValue.Int(s.rollbackSuspected)
                if (s.witnessPeers.isNotEmpty()) o["witness_peers"] = JsonValue.Arr(s.witnessPeers.map { JsonValue.Str(it) })
                if (s.witnessCounters.isNotEmpty()) o["witness_counters"] = ints(s.witnessCounters)
                if (s.generationOffset != 0L) o["generation_offset"] = JsonValue.Int(s.generationOffset)
                // Per-peer last sync times (UX workstream 6, local only): written only when known.
                if (s.peerSyncedAt.isNotEmpty()) o["peer_synced_at"] = ints(s.peerSyncedAt)
                // Wi-Fi peers that take documents (attachment sync, 2026-10-29): written only when not empty.
                if (s.attachmentPeers.isNotEmpty()) o["attachment_peers"] = JsonValue.Arr(s.attachmentPeers.map { JsonValue.Str(it) })
                // Members added by another device and not confirmed yet (desktop `unacked_members`): only when not empty.
                if (s.unackedMembers.isNotEmpty()) o["unacked_members"] = JsonValue.Arr(s.unackedMembers.map { JsonValue.Str(it) })
                // Personal collections (sub-plan 07): Wi-Fi peers that read collection states, written when not empty.
                if (s.collectionPeers.isNotEmpty()) o["collection_peers"] = JsonValue.Arr(s.collectionPeers.map { JsonValue.Str(it) })
                // Custom item icons (contract 2026-11-30): Wi-Fi peers that read icon states, written when not empty.
                if (s.iconPeers.isNotEmpty()) o["icon_peers"] = JsonValue.Arr(s.iconPeers.map { JsonValue.Str(it) })
                // Wi-Fi peers that read the emergency access plan (sub-plan 08, desktop `heir_peers`): only when not empty.
                if (s.heirPeers.isNotEmpty()) o["heir_peers"] = JsonValue.Arr(s.heirPeers.map { JsonValue.Str(it) })
                // Devices paired with this phone as the Wi-Fi host (the Mac's `lan_peers`): only when not empty.
                if (s.lanPeers.isNotEmpty()) o["lan_peers"] = JsonValue.Arr(s.lanPeers.map { it.json })
                // Removal v2 (2026-11-26): accepted removal records, peers that take the key over Wi-Fi, and the
                // seen epoch of the QR-paired host. Only when not empty; older states read them as empty.
                if (s.removals.isNotEmpty()) o["removals"] = JsonValue.Arr(s.removals.map { JsonValue.Str(it) })
                if (s.rekeyPeers.isNotEmpty()) o["rekey_peers"] = JsonValue.Arr(s.rekeyPeers.map { JsonValue.Str(it) })
                if (s.pairedSeenEpochs.isNotEmpty()) o["paired_seen_epochs"] = ints(s.pairedSeenEpochs.toSortedMap())
                // Removal fix wave (2026-11-26, desktop `record_signers`, `rotation_note`, `note_bound`,
                // `cloud_lag_since`): pinned record signers, the held rotation note and its binding, the cloud-lag time.
                if (s.recordSigners.isNotEmpty()) {
                    o["record_signers"] = JsonValue.Obj(s.recordSigners.toSortedMap().mapValues { JsonValue.Str(it.value) })
                }
                s.rotationNote?.let { o["rotation_note"] = b64(it) }
                if (s.noteBound) o["note_bound"] = JsonValue.Bool(true)
                if (s.cloudLagSince != 0L) o["cloud_lag_since"] = JsonValue.Int(s.cloudLagSince)
            },
        )

        private const val MAX_INT53: Long = (1L shl 53) - 1
        private const val MAX_WITNESS_PEERS = 64

        /** A witness map (absent: empty): at most 64 valid ids, each an int 0..2**53-1. */
        private fun witnessInts(f: Fields, k: String): Map<String, Long> {
            if (!f.o.containsKey(k)) return emptyMap()
            val m = f.ints(k)
            if (m.size > MAX_WITNESS_PEERS || m.any { (d, g) -> !Identifier.isValid(d) || g !in 0..MAX_INT53 }) throw corrupt(k)
            return m.toSortedMap()
        }

        private class Fields(v: JsonValue) {
            val o: Map<String, JsonValue> = (v as? JsonValue.Obj)?.fields ?: throw corrupt("state")

            fun str(k: String): String = (o[k] as? JsonValue.Str)?.v ?: throw corrupt(k)
            fun optStr(k: String): String? = if (o[k] == JsonValue.Null) null else str(k)
            fun int(k: String): Long = (o[k] as? JsonValue.Int)?.v ?: throw corrupt(k)
            fun optInt(k: String): Long? = if (o[k] == JsonValue.Null) null else int(k)
            fun bool(k: String): Boolean = (o[k] as? JsonValue.Bool)?.v ?: throw corrupt(k)
            fun bytes(k: String): ByteArray = try {
                Base64Std.decodeStrict(str(k))
            } catch (e: Base64Exception) {
                throw corrupt(k)
            }
            fun dict(k: String): Map<String, JsonValue> = (o[k] as? JsonValue.Obj)?.fields ?: throw corrupt(k)
            fun ints(k: String): Map<String, Long> = dict(k).mapValues { (it.value as? JsonValue.Int)?.v ?: throw corrupt(k) }
        }

        internal fun decodeMeta(v: JsonValue): SyncMeta {
            val f = Fields(v)
            return SyncMeta(f.optStr("digest"), f.optStr("body"), f.optInt("updated_at"), f.ints("vv"), f.bool("deleted"), f.optInt("deleted_at"))
        }

        internal fun decodeSync(v: JsonValue): SyncGroupState {
            val f = Fields(v)
            val identity = try {
                DeviceIdentity(f.str("device_id"), f.bytes("signing"), f.bytes("exchange"))
            } catch (e: DeviceIdentityException) {
                throw corrupt("identity")
            }
            val members = (f.o["members"] as? JsonValue.Arr)?.items ?: throw corrupt("members")
            // Pinned view signing keys (audit M-7); absent in states stored before the pins existed.
            val signers = if (!f.o.containsKey("view_signers")) emptyMap() else f.dict("view_signers").mapValues {
                (it.value as? JsonValue.Str)?.v ?: throw corrupt("view_signers")
            }
            return SyncGroupState(
                groupId = f.str("group_id"), epoch = f.int("epoch"), key = f.bytes("key"), identity = identity,
                installId = f.str("install_id"), hasFolder = f.bool("has_folder"), lastSeen = f.ints("last_seen"),
                peerDigests = f.dict("peer_digests").mapValues { (it.value as? JsonValue.Str)?.v ?: throw corrupt("peer_digests") },
                membersEpoch = f.int("members_epoch"),
                members = members.map { (it as? JsonValue.Str)?.v ?: throw corrupt("members") },
                keyring = if (f.o["keyring"] == JsonValue.Null) null else f.bytes("keyring"),
                ownCounter = f.int("own_counter"),
                viewSigners = signers,
                peerGenerations = witnessInts(f, "peer_generations"),
                rollbackSuspected = optWitnessInt(f, "rollback_suspected"),
                witnessPeers = witnessPeers(f, "witness_peers"),
                witnessCounters = witnessInts(f, "witness_counters"),
                generationOffset = optWitnessInt(f, "generation_offset"),
                peerSyncedAt = witnessInts(f, "peer_synced_at"),
                attachmentPeers = witnessPeers(f, "attachment_peers"),
                unackedMembers = witnessPeers(f, "unacked_members"),
                // Absent in older states; unique valid ids, at most 64, kept sorted (desktop `collection_peers`).
                collectionPeers = witnessPeers(f, "collection_peers"),
                heirPeers = witnessPeers(f, "heir_peers"),
                lanPeers = lanPeers(f),
                removals = removals(f),
                rekeyPeers = witnessPeers(f, "rekey_peers"),
                pairedSeenEpochs = pairedSeenEpochs(f),
                recordSigners = recordSigners(f),
                rotationNote = rotationNote(f),
                noteBound = if (f.o.containsKey("note_bound")) f.bool("note_bound") else false,
                cloudLagSince = optWitnessInt(f, "cloud_lag_since"),
                iconPeers = iconPeers(f),
            )
        }

        /**
         * Wi-Fi peers that read icon states (absent in older states). Read tolerantly: a malformed list only means the
         * peers are asked again ([app.localgatekeys.core.lan.LanRemoval.featuresDue]), never an unreadable store.
         */
        private fun iconPeers(f: Fields): List<String> = try {
            witnessPeers(f, "icon_peers")
        } catch (e: Exception) {
            emptyList()
        }

        /**
         * Pinned record signers (absent in older states): at most [RemovalRecords.MAX_RECORD_SIGNERS] valid ids, each a
         * strict standard base64 32-byte key (desktop `record_signers`).
         */
        private fun recordSigners(f: Fields): Map<String, String> {
            val k = "record_signers"
            if (!f.o.containsKey(k)) return emptyMap()
            val m = f.dict(k).mapValues { (it.value as? JsonValue.Str)?.v ?: throw corrupt(k) }
            if (m.size > app.localgatekeys.core.sync.RemovalRecords.MAX_RECORD_SIGNERS) throw corrupt(k)
            for ((d, key) in m) {
                val raw = try {
                    Base64Std.decodeStrict(key)
                } catch (e: Base64Exception) {
                    throw corrupt(k)
                }
                if (!Identifier.isValid(d) || raw.size != 32) throw corrupt(k)
            }
            return m.toSortedMap()
        }

        /** The held rotation note (absent or null: none): strict base64 of 1..[RotationNote.MAX_NOTE_BYTES] bytes. */
        private fun rotationNote(f: Fields): ByteArray? {
            val k = "rotation_note"
            if (!f.o.containsKey(k) || f.o[k] == JsonValue.Null) return null
            val raw = f.bytes(k)
            if (raw.isEmpty() || raw.size > app.localgatekeys.core.sync.RotationNote.MAX_NOTE_BYTES) throw corrupt(k)
            return raw
        }

        /** Accepted removal records (absent in older states): at most [RemovalRecords.MAX_RECORDS] base64 strings. */
        private fun removals(f: Fields): List<String> {
            if (!f.o.containsKey("removals")) return emptyList()
            val items = (f.o["removals"] as? JsonValue.Arr)?.items ?: throw corrupt("removals")
            val records = items.map { (it as? JsonValue.Str)?.v ?: throw corrupt("removals") }
            if (records.size > app.localgatekeys.core.sync.RemovalRecords.MAX_RECORDS) throw corrupt("removals")
            return records
        }

        /** Seen epochs of QR-paired hosts (absent in older states): at most 16 valid ids, each epoch 1..2**53-1. */
        private fun pairedSeenEpochs(f: Fields): Map<String, Long> {
            val k = "paired_seen_epochs"
            if (!f.o.containsKey(k)) return emptyMap()
            val m = f.ints(k)
            if (m.size > 16 || m.any { (d, e) -> !Identifier.isValid(d) || e !in 1..MAX_INT53 }) throw corrupt(k)
            return m.toSortedMap()
        }

        /** Pinned Wi-Fi peers of a phone host (absent in older states): at most [LanPeers.MAX_PEERS], unique ids. */
        private fun lanPeers(f: Fields): List<LanPeer> {
            if (!f.o.containsKey("lan_peers")) return emptyList()
            val items = (f.o["lan_peers"] as? JsonValue.Arr)?.items ?: throw corrupt("lan_peers")
            val peers = try {
                items.map { LanPeer.fromJson(it) }
            } catch (e: Exception) {
                throw corrupt("lan_peers")
            }
            if (peers.size > app.localgatekeys.core.lan.LanPeers.MAX_PEERS || peers.map { it.deviceId }.toSet().size != peers.size) {
                throw corrupt("lan_peers")
            }
            return peers
        }

        private fun optWitnessInt(f: Fields, k: String): Long {
            if (!f.o.containsKey(k)) return 0
            val v = f.int(k)
            if (v !in 0..MAX_INT53) throw corrupt(k)
            return v
        }

        private fun witnessPeers(f: Fields, k: String): List<String> {
            if (!f.o.containsKey(k)) return emptyList()
            val items = (f.o[k] as? JsonValue.Arr)?.items ?: throw corrupt(k)
            val ids = items.map { (it as? JsonValue.Str)?.v ?: throw corrupt(k) }
            if (ids.size > MAX_WITNESS_PEERS || ids.toSet().size != ids.size || !ids.all { Identifier.isValid(it) }) {
                throw corrupt(k)
            }
            return ids.sorted()
        }
    }
}

/** The file-system reads whose failures must never be mistaken for "absent"; tests substitute failing versions. */
internal interface StoreFs {
    /** True only when the file system definitely says the path does not exist. */
    fun notExists(p: java.nio.file.Path): Boolean
    fun readAllBytes(p: java.nio.file.Path): ByteArray
    fun newInputStream(p: java.nio.file.Path): java.io.InputStream
}

internal object NioStoreFs : StoreFs {
    override fun notExists(p: java.nio.file.Path): Boolean = Files.notExists(p)
    override fun readAllBytes(p: java.nio.file.Path): ByteArray = Files.readAllBytes(p)
    override fun newInputStream(p: java.nio.file.Path): java.io.InputStream = Files.newInputStream(p)
}
