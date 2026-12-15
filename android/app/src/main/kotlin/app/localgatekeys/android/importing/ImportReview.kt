package app.localgatekeys.android.importing

import app.localgatekeys.android.R
import app.localgatekeys.android.collections.CollectionsModel
import app.localgatekeys.android.i18n.Txt
import androidx.annotation.StringRes
import app.localgatekeys.android.editor.EditorKind
import app.localgatekeys.android.editor.EditorModel
import app.localgatekeys.android.pro.ItemLimit
import app.localgatekeys.android.pro.WaitingItems
import app.localgatekeys.android.pro.WaitingList
import app.localgatekeys.android.vault.LocalStoreException
import app.localgatekeys.core.importing.CxfImport
import app.localgatekeys.core.importing.ImportCandidate
import app.localgatekeys.core.importing.ImportCustomField
import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.importing.ImportResult
import app.localgatekeys.core.importing.ImportSkip
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Casefold
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.pro.LockedItems
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.NormaliseException
import app.localgatekeys.core.records.Origin
import app.localgatekeys.core.records.PyStrip
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.totp.Totp
import app.localgatekeys.core.sync.itemRecords

/** What the person chose for one row (Windows `import_workflow.DECISIONS`; `add` is [ADD]). */
enum class ImportDecision(@StringRes val label: Int) {
    ADD(R.string.import_decision_add),
    SKIP(R.string.import_decision_skip),

    /** Overwrite the existing item's title, password and details. */
    REPLACE(R.string.incoming_sheet_replace),

    /** Keep a secure-note copy beside the existing account (Windows `keep_both`). */
    KEEP_BOTH(R.string.incoming_sheet_keep_both),
}

enum class ImportRowStatus { NEW, DUPLICATE, CONFLICT, SKIPPED_SOURCE }

/** One record as it will be saved (Windows `ImportedRecord` after `normalise_records`). toString shows no values. */
data class ImportDraft(
    val kind: Kind,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val notes: String = "",
    val totp: String = "",
    val urls: List<String> = emptyList(),
    val customFields: List<ImportCustomField> = emptyList(),
    val tags: List<String> = emptyList(),
    val folder: String = "",
    val favourite: Boolean = false,
    val identity: Map<String, String> = emptyMap(),
    val card: Map<String, String> = emptyMap(),
    /** A passkey's vault payload (core `CxfImport.PASSKEY_KEYS`, the private key included). */
    val passkey: Map<String, String> = emptyMap(),
    /** When the source last changed the item (Unix seconds), if the export says; dates a conflict option. */
    val modified: Long? = null,
) {
    enum class Kind(val raw: String) { LOGIN("login"), NOTE("note"), CARD("card"), IDENTITY("identity"), PASSKEY("passkey") }

    override fun toString(): String = "ImportDraft(kind=$kind, fields=${customFields.size})"
}

/** One review row. [webUrls]: the login's canonical origins (the first is the primary one), at most 20. */
data class ImportRow(
    val id: Int,
    val sourceRow: Int,
    val draft: ImportDraft,
    /** Values a card or identity cannot hold, kept in an "extra details" secure note. */
    val extra: ImportDraft? = null,
    val webUrls: List<String> = emptyList(),
    val base: ImportRowStatus = ImportRowStatus.NEW,
    val decision: ImportDecision = ImportDecision.ADD,
    val targetId: String? = null,
    /** The target record as reviewed; the commit refuses a target that changed since. */
    val targetRecord: JsonValue? = null,
    /**
     * Held back, not written ("Needs Pro"): only when the import has no waiting list to keep its arrivals in (no local
     * data); with one, such a row is [waiting] instead.
     */
    val limited: Boolean = false,
    /**
     * No free place left on the free plan: the row IS imported, and the items it creates wait for Pro (contract
     * 2026-12-01 L2 rule 4, "Waits for Pro"). An item it updates keeps its own state.
     */
    val waiting: Boolean = false,
    /** Why the source row could not be imported (the Windows message), for [ImportRowStatus.SKIPPED_SOURCE]. */
    val reason: String? = null,
    /**
     * The target is in a collection shared with this vault as view only (sub-plan 07, 5l review): it is never replaced,
     * as on Windows (`check_writable`); Skip or Keep both only.
     */
    val readOnly: Boolean = false,
    /** The [ImportConflict.id] of the group this login belongs to (its decision is the group's, not the row's). */
    val conflict: Int? = null,
    /** The row whose login takes this row's password into its history ("Keep this one"): not added on its own. */
    val mergedInto: Int? = null,
    /** The "(imported copy)" note this repeat would make is in the vault already (an earlier run of the import). */
    val copySaved: Boolean = false,
) {
    val kind: ImportDraft.Kind get() = draft.kind
    val title: String get() = draft.title
    val origin: String get() = webUrls.firstOrNull() ?: ""

    /** A repeat of an earlier row of the same import (Windows `in_import_duplicate`). */
    val inImportDuplicate: Boolean get() = base == ImportRowStatus.DUPLICATE && targetId == null

    fun stateLabel(t: Txt): String = when {
        limited -> t.s(R.string.import_needs_pro)
        waiting -> t.s(R.string.import_waits_for_pro)
        else -> t.s(decision.label)
    }

    /** Live items this row's decision creates: the free-plan slots it needs (Windows `new_items`). */
    val newItems: Int
        get() {
            val extraCount = if (extra == null) 0 else 1
            return when (decision) {
                ImportDecision.SKIP -> 0
                ImportDecision.ADD, ImportDecision.KEEP_BOTH -> 1 + if (kind == ImportDraft.Kind.LOGIN) 0 else extraCount
                ImportDecision.REPLACE -> if (kind == ImportDraft.Kind.LOGIN) 0 else extraCount
            }
        }

    /** The decisions this row can take (Windows `ImportPlan.set_decision`). */
    val choices: List<ImportDecision>
        get() = when {
            base == ImportRowStatus.SKIPPED_SOURCE -> listOf(ImportDecision.SKIP)
            base == ImportRowStatus.NEW -> listOf(ImportDecision.ADD, ImportDecision.SKIP)
            inImportDuplicate || readOnly -> listOf(ImportDecision.SKIP, ImportDecision.KEEP_BOTH)
            else -> listOf(ImportDecision.SKIP, ImportDecision.REPLACE, ImportDecision.KEEP_BOTH)
        }

    override fun toString(): String = "ImportRow(id=$id, row=$sourceRow, kind=$kind, base=$base, decision=$decision, limited=$limited, waiting=$waiting)"
}

data class ImportOutcome(
    val created: Int,
    val updated: Int,
    val skipped: Int,
    /** Rows held back (no waiting list to keep them in). */
    val limited: Int,
    /** Logins with different passwords kept as one ("Keep this one"), and the other passwords saved in their history. */
    val keptOne: Int = 0,
    val savedInHistory: Int = 0,
    /** Rows written whose new items wait for Pro (counted in [created] too). */
    val waiting: Int = 0,
) {
    /** "3 added · 1 updated · 2 skipped · 4 waiting: upgrade to Pro, then import again"; zero parts left out. */
    fun notice(t: Txt): String {
        val parts = ArrayList<String>()
        if (created > 0) parts.add(t.plural(R.plurals.import_outcome_added, created, created))
        if (updated > 0) parts.add(t.plural(R.plurals.import_outcome_updated, updated, updated))
        if (skipped > 0) parts.add(t.plural(R.plurals.import_outcome_skipped, skipped, skipped))
        if (limited > 0) parts.add(t.plural(R.plurals.import_outcome_waiting, limited, limited))
        if (waiting > 0) parts.add(t.plural(R.plurals.switch_report_waiting, waiting, waiting))
        return if (parts.isEmpty()) t.s(R.string.import_outcome_nothing) else parts.joinToString(" · ")
    }
}

class ImportReviewException(val kind: Kind, val row: Int = 0, val detail: String = "") : Exception(kind.name) {
    enum class Kind {
        TARGET_CHANGED, TARGET_REVISION_CHANGED, ITEM_LIMIT, INVALID, ITEM_NOT_SAVED, READ_ONLY,

        /** The 2FA lock is on and codes are locked: the file's 2FA secrets cannot be sealed until they are unlocked. */
        TOTP_LOCKED,
    }

    /** What the person reads; [message] stays the stable kind name. */
    fun text(t: Txt): String = when (kind) {
        Kind.TARGET_CHANGED -> t.s(R.string.import_workflow_import_target_changed_after_review)
        Kind.TARGET_REVISION_CHANGED -> t.s(R.string.import_workflow_import_target_revision_changed_after)
        Kind.ITEM_LIMIT -> t.plural(R.plurals.import_error_item_limit, ItemLimit.FREE_ITEMS, ItemLimit.FREE_ITEMS)
        Kind.INVALID -> t.s(R.string.import_workflow_row, row, detail)
        Kind.ITEM_NOT_SAVED -> t.s(R.string.import_error_row_not_saved, row)
        Kind.READ_ONLY -> t.s(R.string.collections_read_only_item)
        Kind.TOTP_LOCKED -> t.s(R.string.editor_totp_needs_unlock)
    }
}

/**
 * The review step of an import: a port of `ios/App/Import/ImportReviewModel.swift` (itself Windows `import_workflow.py`:
 * `normalise_records`, `classify_rows`, `set_decision`/`recompute_limits`/`limit_note`, `apply_import_plan`). Passkeys
 * (Credential Exchange files) are saved as the desktop's `passkey` items, checked by the core normaliser first. Rows already in the vault default to Skip, repeats inside the import too (a repeat with another password
 * is kept as a secure-note copy); on the free plan rows past the free places are imported and wait for Pro (contract
 * 2026-12-01: their ids go to [waitingList] before the records are written; with no list they are held back as before)
 * and the two-factor keys of the rows that are ready to use are kept as hidden custom fields (a waiting row keeps its
 * key as a key, for when Pro arrives). Records are made as the phone editor makes them ([EditorModel.newRecord], core
 * `Normalise.normalForm`, `Wrapper.make`) and [commit] writes every reviewed row in one store commit.
 */
class ImportReview(
    result: ImportResult,
    snapshot: StoreSnapshot,
    isPro: Boolean,
    private val clock: UnixClock,
    private val random: RandomSource,
    private val t: Txt,
    /** The file's format: the `from-<slug>` tag of every item the import writes and the source shown in conflicts. */
    private val format: ImportFormat? = null,
    /** Where the rows past the free places are kept waiting for Pro; null: they are held back (not written). */
    private val waitingList: WaitingList? = null,
    /**
     * 2FA lock (spec 2026-12-02 section 2): a new 2FA setup and the stored one it replaces (null: none) to the dict to
     * store, sealed while the lock is on ([app.localgatekeys.android.vault.TotpLockVault.sealForSave]); throws
     * [app.localgatekeys.android.vault.TotpLockVaultException] while codes are locked.
     */
    private val sealTotp: (Map<String, JsonValue>, Map<String, JsonValue>?) -> Map<String, JsonValue> = { t, _ -> t },
) {
    /** [sealTotp] over a `totp` value; a locked 2FA lock stops the import before anything is written. */
    private fun sealed(v: JsonValue, previous: JsonValue?): JsonValue {
        val t = (v as? JsonValue.Obj)?.fields ?: return v
        return try {
            JsonValue.Obj(sealTotp(t, (previous as? JsonValue.Obj)?.fields))
        } catch (e: app.localgatekeys.android.vault.TotpLockVaultException) {
            throw ImportReviewException(ImportReviewException.Kind.TOTP_LOCKED)
        }
    }

    var rows: List<ImportRow>
        private set

    /** Logins with the same site and username but different passwords (spec 2026-11-21), in file order. */
    var conflicts: List<ImportConflict>
        private set

    /** The source app's name, for the options' "Bitwarden · changed ..." line. */
    val sourceName: String = ImportProvenance.appName(format)

    private val sourceTag: String? = ImportProvenance.tag(format)

    /** Windows review messages (capped at 50 plus an "...and N more" line), then the two-factor keys kept as fields. */
    val issues: List<String> get() = baseIssues + totpKeptLine()

    private val baseIssues: List<String>

    /** Items that use free places now (waiting items do not); null on Pro. */
    private val usableAtReview: Int? = if (isPro) null else ItemLimit.usableCount(snapshot, waitingList?.ids ?: WaitingItems.stored)

    /** Free places left on the free plan; null on Pro. */
    val freeSlots: Int? = usableAtReview?.let { maxOf(0, ItemLimit.FREE_ITEMS - it) }

    init {
        val (normal, normIssues) = normalise(result.candidates, t)
        val list = normal.toMutableList()
        val kept = cap(normIssues, t)
        classify(list, snapshot)
        conflicts = conflictGroups(list)
        for (skip in result.skipped) {
            val row = skip.row ?: 0
            list.add(
                ImportRow(
                    list.size, row, ImportDraft(ImportDraft.Kind.NOTE, title = t.s(R.string.import_row_n, row)),
                    base = ImportRowStatus.SKIPPED_SOURCE, decision = ImportDecision.SKIP, reason = skipText(skip, t),
                ),
            )
        }
        rows = list
        baseIssues = cap(result.skipped.map { skipText(it, t) }, t) + kept
        deriveConflictRows()
        recomputeLimits()
    }

    /** Windows `ImportPlan.set_decision`: a decision the row cannot take is ignored. */
    fun set(decision: ImportDecision, id: Int) {
        val i = rows.indexOfFirst { it.id == id }
        if (i < 0 || rows[i].conflict != null || decision !in rows[i].choices) return
        rows = rows.toMutableList().also { it[i] = it[i].copy(decision = decision) }
        recomputeLimits()
    }

    /** Every row that is in the vault already (same data or not) set to [decision] where it can take it. */
    fun setAllExisting(decision: ImportDecision) {
        rows = rows.map { r -> if (r.conflict == null && (r.base == ImportRowStatus.CONFLICT || r.base == ImportRowStatus.DUPLICATE)) { if (decision in r.choices) r.copy(decision = decision) else r } else r }
        recomputeLimits()
    }

    /** "Keep this one": conflict [id] keeps option [option]; the others go to its password history. */
    fun pick(id: Int, option: Int) = updateConflict(id) {
        if (option in it.options.indices) it.copy(decision = ConflictDecision.PICK, picked = option, decided = true) else it
    }

    /** Keep both (today's note copies) or Skip (vault groups only) for conflict [id]. */
    fun setConflict(id: Int, decision: ConflictDecision) = updateConflict(id) {
        if (decision in it.choices) it.copy(decision = decision, decided = true) else it
    }

    /** Rule 8: every conflict back to its default pick (the newest password). */
    fun useNewestForAll() {
        conflicts = conflicts.map { it.copy(decision = ConflictDecision.PICK, picked = it.defaultPick, decided = true) }
        deriveConflictRows()
        recomputeLimits()
    }

    private fun updateConflict(id: Int, change: (ImportConflict) -> ImportConflict) {
        if (conflicts.none { it.id == id }) return
        conflicts = conflicts.map { if (it.id == id) change(it) else it }
        deriveConflictRows()
        recomputeLimits()
    }

    /**
     * The rows of each conflict group follow the group's decision (rule 5): Keep this one leaves one row that writes
     * (Replace of the vault entry, or Add of the row with the picked password) and merges the rest into it; Keep both is
     * today's per-row behaviour (a secure-note copy per other password); Skip drops them all.
     */
    private fun deriveConflictRows() {
        if (conflicts.isEmpty()) return
        val list = rows.toMutableList()
        val at = HashMap<Int, Int>()
        for (i in list.indices) at[list[i].id] = i
        for (g in conflicts) {
            val group = g.rowIds.mapNotNull { at[it] }
            when (g.decision) {
                ConflictDecision.PICK -> {
                    val carrier = if (g.hasVault) list[group.first()].id else g.options[g.picked].rowIds.first()
                    for (i in group) {
                        val r = list[i]
                        list[i] = if (r.id == carrier) {
                            r.copy(decision = if (g.hasVault) ImportDecision.REPLACE else ImportDecision.ADD, mergedInto = null)
                        } else {
                            r.copy(decision = ImportDecision.SKIP, mergedInto = carrier)
                        }
                    }
                }
                ConflictDecision.KEEP_BOTH -> {
                    val seen = HashSet<String>()
                    g.options.firstOrNull { it.vault }?.let { seen.add(it.password) }
                    for ((n, i) in group.withIndex()) {
                        val r = list[i]
                        val pw = r.draft.password
                        val decision = when {
                            g.options.none { it.password == pw } -> ImportDecision.SKIP // already in the entry's history
                            !g.hasVault && n == 0 -> ImportDecision.ADD
                            pw in seen || r.copySaved -> ImportDecision.SKIP
                            else -> ImportDecision.KEEP_BOTH
                        }
                        seen.add(pw)
                        list[i] = r.copy(decision = decision, mergedInto = null)
                    }
                }
                ConflictDecision.SKIP -> for (i in group) list[i] = list[i].copy(decision = ImportDecision.SKIP, mergedInto = null)
            }
        }
        rows = list
    }

    private fun recomputeLimits() {
        rows = placed(rows, usableAtReview)
    }

    /**
     * Contract rule 4 (`placeArrivals`, greedy in row order) over [list] with [usable] items using free places (null: Pro,
     * everything usable): a row that does not fit waits for Pro, or is held back when there is no [waitingList].
     */
    private fun placed(list: List<ImportRow>, usable: Int?): List<ImportRow> {
        if (usable == null) return list.map { it.copy(limited = false, waiting = false) }
        val placements = LockedItems.placeArrivals(list.map { it.newItems }, usable, isPro = false)
        return list.mapIndexed { i, r ->
            val over = placements[i] == LockedItems.Placement.LOCKED
            r.copy(limited = over && waitingList == null, waiting = over && waitingList != null)
        }
    }

    private val importedCount: Int get() = rows.count { it.decision != ImportDecision.SKIP && !it.limited }

    /** Rows that are imported and wait for Pro. */
    private val waitingCount: Int get() = rows.count { it.waiting && it.decision != ImportDecision.SKIP }

    /**
     * Windows `limit_note`: "" on Pro. With rows waiting (contract 2026-12-01 L9): how many places are used and what
     * happens to the rest, then "{n} will be ready to use on the free plan; {m} will be imported and wait for Pro".
     */
    val limitNote: String
        get() {
            val slots = freeSlots ?: return ""
            val used = usableAtReview ?: 0
            val waiting = waitingCount
            if (waiting > 0) {
                val head = if (slots > 0) {
                    t.plural(R.plurals.import_sheet_free_room_waiting, slots, used, ItemLimit.FREE_ITEMS, slots)
                } else {
                    t.s(R.string.import_sheet_free_full_waiting, used, ItemLimit.FREE_ITEMS)
                }
                return head + " " + t.s(R.string.import_workflow_will_be_imported_waiting, importedCount - waiting, waiting)
            }
            val limited = rows.count { it.limited }
            if (limited == 0) return t.plural(R.plurals.import_free_slots_left, slots, slots)
            return t.plural(R.plurals.import_workflow_will_be_imported_on_free, importedCount, importedCount) + " " +
                t.plural(R.plurals.import_workflow_need_pro, limited, limited)
        }

    /** "2FA codes need LocalGateKeys Pro: n setup keys kept as hidden custom fields." for the rows ready to use. */
    private fun totpKeptLine(): List<String> {
        if (freeSlots == null) return emptyList()
        val n = rows.count { it.decision != ImportDecision.SKIP && it.mergedInto == null && !it.limited && !it.waiting && totpAsField(it) != null }
        return if (n == 0) emptyList() else listOf(t.plural(R.plurals.import_issue_totp_kept, n, n))
    }

    val summary: String
        get() {
            val parts = ArrayList<String>()
            if (rows.none { it.limited }) parts.add(t.plural(R.plurals.import_will_be_imported, importedCount, importedCount))
            if (limitNote.isNotEmpty()) parts.add(limitNote)
            val skipped = rows.count { it.decision == ImportDecision.SKIP && !it.limited && it.mergedInto == null }
            if (skipped > 0) parts.add(t.plural(R.plurals.import_outcome_skipped, skipped, skipped))
            return parts.joinToString(" · ")
        }

    val willImport: Int get() = importedCount

    /**
     * Applies the reviewed rows in one commit (none when nothing changes), re-checking every target and the free places
     * against the store as it is now (a row that no longer fits waits; [rows] then shows the final placement); a stale
     * commit is planned again once. The ids of waiting arrivals are stored in [waitingList] BEFORE the records (list
     * first). Call off the main thread.
     */
    fun commit(store: ItemStore): ImportOutcome = try {
        apply(store)
    } catch (e: LocalStoreException) {
        if (e.kind != LocalStoreException.Kind.STALE) throw e
        apply(store)
    }

    private fun apply(store: ItemStore): ImportOutcome {
        val snap = store.load()
        val records = LinkedHashMap(snap.records)
        val stamp = clock.now
        // The free places as they are now (a sync or another screen may have used one since the review).
        val lockedNow = (waitingList?.ids ?: WaitingItems.stored).toHashSet()
        if (freeSlots != null) rows = placed(rows, ItemLimit.usableCount(snap, lockedNow))
        val free = freeSlots != null
        // The ids this import creates waiting for Pro, stored before the records.
        val arrivedWaiting = ArrayList<String>()
        var rowWaiting = false
        // The live web logins as [match] sees them, kept current as rows are created: calling [match] per row rescanned
        // the whole store each time, which took minutes at 20,000 rows (owner decisions B).
        val live = HashSet<Pair<String, String?>>()
        for ((id, w) in records) webLoginKey(id, w, snap)?.let { live.add(it) }
        fun made(id: String) {
            webLoginKey(id, records[id], snap)?.let { live.add(it) }
            if (rowWaiting) arrivedWaiting.add(id)
        }
        var created = 0
        var updated = 0
        var skipped = 0
        var limited = 0
        var keptOne = 0
        var saved = 0
        var waiting = 0
        val groups = conflicts.associateBy { it.id }
        // The rows as written (a usable row's 2FA key moved into its hidden field), for the report after the import.
        val converted = HashMap<Int, ImportRow>()
        for ((index, reviewed) in rows.withIndex()) {
            // Its password goes into the history of the group's one login.
            if (reviewed.mergedInto != null) continue
            if (reviewed.limited) { limited++; continue }
            rowWaiting = reviewed.waiting
            if (rowWaiting && reviewed.decision != ImportDecision.SKIP) waiting++
            // On the free plan a two-factor key of a row ready to use is kept as a hidden field (TOTP needs Pro); a
            // waiting row, or one that updates a waiting item, keeps it as a key for when Pro arrives.
            val row = if (free && !rowWaiting && (reviewed.targetId ?: "") !in lockedNow) totpAsField(reviewed) ?: reviewed else reviewed
            if (row !== reviewed) converted[index] = row
            val group = row.conflict?.let { groups[it] }
            if (group != null && group.decision == ConflictDecision.PICK) {
                val target = group.targetId
                if (target != null) {
                    if (CollectionsModel.itemIsReadOnly(target, snap)) throw ImportReviewException(ImportReviewException.Kind.READ_ONLY, row.sourceRow)
                    saved += keepOne(group, row, target, records, snap, stamp)
                    updated++
                } else {
                    if ((row.origin to row.draft.username) in live) throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
                    val older = olderPasswords(group).take(HISTORY_LIMIT)
                    val pickedOption = group.options[group.picked]
                    made(create(row.draft.copy(password = pickedOption.password), row, records, stamp, older, pickedOption.date)); created++
                    saved += older.size
                }
                keptOne++
                continue
            }
            when (row.decision) {
                ImportDecision.SKIP -> skipped++
                ImportDecision.ADD -> {
                    if (row.kind == ImportDraft.Kind.LOGIN && (row.origin to row.draft.username) in live) {
                        throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
                    }
                    made(create(row.draft, row, records, stamp, sourceDate = row.draft.modified)); created++
                    row.extra?.let { made(create(it, row, records, stamp)); created++ }
                }
                ImportDecision.KEEP_BOTH -> {
                    if (row.kind == ImportDraft.Kind.LOGIN) {
                        val copy = loginAsNote(row.draft, row.sourceRow).copy(title = prefix("${row.draft.title} (imported copy)", MAX_TITLE))
                        made(create(copy, row, records, stamp)); created++
                    } else {
                        made(create(row.draft, row, records, stamp)); created++
                        row.extra?.let { made(create(it, row, records, stamp)); created++ }
                    }
                }
                ImportDecision.REPLACE -> {
                    val target = row.targetId ?: throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
                    // A view-only item is never changed here, also when it became view-only after the review.
                    if (CollectionsModel.itemIsReadOnly(target, snap)) throw ImportReviewException(ImportReviewException.Kind.READ_ONLY, row.sourceRow)
                    update(row, target, records, snap, stamp)
                    updated++
                    if (row.kind != ImportDraft.Kind.LOGIN) row.extra?.let { made(create(it, row, records, stamp)); created++ }
                }
            }
        }
        if (created + updated > 0) {
            if (arrivedWaiting.isNotEmpty()) {
                val list = waitingList ?: throw IllegalStateException("waiting rows need a waiting list")
                list.arrive(arrivedWaiting, ItemLimit.liveIds(snap))
            }
            try {
                store.commit(StoreChange(snap.revision, records, snap.meta, snap.sync))
            } catch (e: Exception) {
                // Nothing was written: these new ids name no item, so they leave the list again (a stale retry makes
                // new ones). Best effort: a stray id is harmless and goes at the next arrival.
                if (arrivedWaiting.isNotEmpty()) runCatching { waitingList?.remove(arrivedWaiting) }
                throw e
            }
        }
        if (converted.isNotEmpty()) rows = rows.mapIndexed { i, r -> converted[i] ?: r }
        return ImportOutcome(created, updated, skipped, limited, keptOne, saved, waiting)
    }

    /** The group's passwords other than the picked one, newest-dated first (undated last, in their order). */
    private fun olderPasswords(g: ImportConflict): List<String> =
        g.options.filterIndexed { i, _ -> i != g.picked }.sortedByDescending { it.date ?: Long.MIN_VALUE }.map { it.password }

    /**
     * "Keep this one" on a vault entry (rule 5), checked as Replace is (refused when the entry changed since the review):
     * the picked password becomes current (the current one goes to the history), then the other passwords are added to
     * the history, newest-dated first, skipping any already there, at most [HISTORY_LIMIT]. Username, addresses and notes
     * stay; tags merge. Returns how many of the other passwords the history now holds.
     */
    private fun keepOne(g: ImportConflict, row: ImportRow, id: String, records: MutableMap<String, JsonValue>, snap: StoreSnapshot, stamp: Long): Int {
        if (snap.meta[id]?.deleted == true) throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
        val stored = ((records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields
            ?: throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
        val reviewed = g.targetRecord
        if (reviewed == null || !EditorModel.same(JsonValue.Obj(stored), reviewed)) {
            throw ImportReviewException(ImportReviewException.Kind.TARGET_REVISION_CHANGED)
        }
        val pickedOption = g.options[g.picked]
        val picked = pickedOption.password
        val older = olderPasswords(g)
        var rec: MutableMap<String, JsonValue> = LinkedHashMap(stored)
        if ((rec["password"] as? JsonValue.Str)?.v != picked) rec = withNewPassword(rec, picked, stamp)
        // Rule 10: an imported password made current keeps its source date; keeping the vault's own leaves created_at alone.
        if (!pickedOption.vault) rec["created_at"] = JsonValue.Int(sourceCreatedAt(pickedOption.date, stamp))
        rec = withHistory(rec, older, stamp)
        val oldTags = ((rec["tags"] as? JsonValue.Arr)?.items ?: emptyList()).mapNotNull { (it as? JsonValue.Str)?.v }
        val rowTags = rows.filter { it.id in g.rowIds }.flatMap { it.draft.tags }
        rec["tags"] = JsonValue.Arr(ImportProvenance.withTag(cleanTags(oldTags + rowTags), sourceTag).map { JsonValue.Str(it) })
        rec["updated_at"] = JsonValue.Int(stamp)
        put(rec, Namespace.ENTRY, records) ?: throw ImportReviewException(ImportReviewException.Kind.ITEM_NOT_SAVED, row.sourceRow)
        val kept = historyPasswords(rec)
        return older.count { it in kept }
    }

    /**
     * Adds [d] as a new record ([history]: a new login's older passwords, newest first); returns its id. A login's
     * `created_at` is [sourceDate], the source date of its password (rule 10), else [stamp].
     */
    private fun create(
        d: ImportDraft, row: ImportRow, records: MutableMap<String, JsonValue>, stamp: Long, history: List<String> = emptyList(),
        sourceDate: Long? = null,
    ): String {
        val record: MutableMap<String, JsonValue>
        val ns: Namespace
        when (d.kind) {
            ImportDraft.Kind.LOGIN -> {
                record = LinkedHashMap(EditorModel.newRecord(EditorKind.WEB, stamp, random))
                record["label"] = JsonValue.Str(d.title)
                record["username"] = JsonValue.Str(d.username)
                record["password"] = JsonValue.Str(d.password)
                record["created_at"] = JsonValue.Int(sourceCreatedAt(sourceDate, stamp))
                if (history.isNotEmpty()) record["password_history"] = JsonValue.Arr(history.map { historyEntry(it, stamp) })
                val scope = linkedMapOf<String, JsonValue>("origin" to JsonValue.Str(row.origin))
                val pages = webPages(d.urls, row.webUrls)
                if (row.webUrls.size > 1 || pages.isNotEmpty()) scope["urls"] = urlRows(row.webUrls, pages)
                record["scope"] = JsonValue.Obj(scope)
                if (d.notes.isNotEmpty()) record["notes"] = JsonValue.Str(d.notes)
                totpValue(d.totp)?.let { record["totp"] = sealed(it, null) }
                if (d.customFields.isNotEmpty()) record["custom_fields"] = fieldsJson(d.customFields)
                record["tags"] = JsonValue.Arr(ImportProvenance.withTag(d.tags, sourceTag).map { JsonValue.Str(it) })
                record["favorite"] = JsonValue.Bool(d.favourite)
                ns = Namespace.ENTRY
            }
            ImportDraft.Kind.PASSKEY -> {
                record = linkedMapOf(
                    "id" to JsonValue.Str(EditorModel.uuid4(random)), "kind" to JsonValue.Str("passkey"), "title" to JsonValue.Str(d.title),
                    "payload" to JsonValue.Obj(payload(d)), "created_at" to JsonValue.Int(stamp), "updated_at" to JsonValue.Int(stamp),
                    "favorite" to JsonValue.Bool(d.favourite), "tags" to JsonValue.Arr(ImportProvenance.withTag(d.tags, sourceTag).map { JsonValue.Str(it) }),
                )
                ns = Namespace.ITEM
            }
            else -> {
                val kind = when (d.kind) {
                    ImportDraft.Kind.CARD -> EditorKind.CARD
                    ImportDraft.Kind.IDENTITY -> EditorKind.IDENTITY
                    else -> EditorKind.NOTE
                }
                record = LinkedHashMap(EditorModel.newRecord(kind, stamp, random))
                record["title"] = JsonValue.Str(d.title)
                // The phone has no collections: the folder becomes a tag (Windows' fallback).
                val tags = if (d.folder.isNotEmpty()) cleanTags(d.tags + folderTag(d.folder)) else d.tags
                record["tags"] = JsonValue.Arr(ImportProvenance.withTag(tags, sourceTag).map { JsonValue.Str(it) })
                record["favorite"] = JsonValue.Bool(d.favourite)
                record["payload"] = JsonValue.Obj(payload(d))
                ns = Namespace.ITEM
            }
        }
        return put(record, ns, records, isNew = true)
            ?: throw ImportReviewException(ImportReviewException.Kind.ITEM_NOT_SAVED, row.sourceRow)
    }

    private fun update(row: ImportRow, id: String, records: MutableMap<String, JsonValue>, snap: StoreSnapshot, stamp: Long) {
        if (snap.meta[id]?.deleted == true) throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
        val stored = ((records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields
            ?: throw ImportReviewException(ImportReviewException.Kind.TARGET_CHANGED)
        val reviewed = row.targetRecord
        if (reviewed == null || !EditorModel.same(JsonValue.Obj(stored), reviewed)) {
            throw ImportReviewException(ImportReviewException.Kind.TARGET_REVISION_CHANGED)
        }
        var rec: MutableMap<String, JsonValue> = LinkedHashMap(stored)
        val d = row.draft
        val oldTags = ((rec["tags"] as? JsonValue.Arr)?.items ?: emptyList()).mapNotNull { (it as? JsonValue.Str)?.v }
        rec["tags"] = JsonValue.Arr(ImportProvenance.withTag(cleanTags(oldTags + d.tags), sourceTag).map { JsonValue.Str(it) })
        rec["favorite"] = JsonValue.Bool(d.favourite || rec["favorite"] == JsonValue.Bool(true))
        val ns: Namespace
        if (row.kind == ImportDraft.Kind.LOGIN) {
            rec["label"] = JsonValue.Str(d.title)
            if ((rec["password"] as? JsonValue.Str)?.v != d.password) rec = withNewPassword(rec, d.password, stamp)
            if (d.notes.isNotEmpty()) rec["notes"] = JsonValue.Str(d.notes)
            totpValue(d.totp)?.let { rec["totp"] = sealed(it, rec["totp"]) }
            if (d.customFields.isNotEmpty()) rec["custom_fields"] = fieldsJson(d.customFields)
            val scope = (rec["scope"] as? JsonValue.Obj)?.fields
            val pages = webPages(d.urls, row.webUrls)
            if ((row.webUrls.size > 1 || pages.isNotEmpty()) && scope != null) {
                // A login without rows has just its origin (desktop `web_urls` migrates it the same way).
                val existing = (scope["urls"] as? JsonValue.Arr)?.items
                    ?: (scope["origin"] as? JsonValue.Str)?.let { listOf(urlRow(it.v, "exact_origin")) } ?: emptyList()
                val added = (urlRows(row.webUrls, pages) as JsonValue.Arr).items.filter { it !in existing }
                rec["scope"] = JsonValue.Obj(LinkedHashMap(scope).apply { put("urls", JsonValue.Arr((existing + added).take(MAX_WEB_URLS))) })
            }
            ns = Namespace.ENTRY
        } else {
            rec["title"] = JsonValue.Str(d.title)
            val p = LinkedHashMap(payload(d))
            val template = ((rec["payload"] as? JsonValue.Obj)?.fields?.get("template_id"))
            if (template != null && template != JsonValue.Null) p["template_id"] = template
            rec["payload"] = JsonValue.Obj(p)
            ns = Namespace.ITEM
        }
        rec["updated_at"] = JsonValue.Int(stamp)
        put(rec, ns, records) ?: throw ImportReviewException(ImportReviewException.Kind.ITEM_NOT_SAVED, row.sourceRow)
    }

    override fun toString(): String = "ImportReview(rows=${rows.size}, freeSlots=$freeSlots)"

    companion object {
        const val MAX_WEB_URLS = 20
        const val MAX_FIELDS = 50
        const val MAX_FIELD_VALUE = 4096
        const val MAX_FIELD_NAME = 100
        const val MAX_TAGS = 20
        const val MAX_TAG_LENGTH = 40
        const val MAX_TITLE = 512
        const val MAX_NOTE_BODY = 20_000
        const val MAX_DIAGNOSTICS = 50
        const val HISTORY_LIMIT = app.localgatekeys.core.records.PasswordHistory.WRITE_LIMIT
        private val IDENTITY_LIMITS = mapOf(
            "name" to 256, "given_name" to 128, "middle_name" to 128, "family_name" to 128, "organization" to 256, "company" to 256,
            "job_title" to 160, "email" to 320, "phone" to 64, "address" to 1024, "address_line1" to 256, "address_line2" to 256,
            "city" to 128, "state" to 128, "postal_code" to 64, "country" to 128, "website" to 2048,
        )
        private const val IDENTITY_MAX_TOTAL = 8192

        /** Free places left on the free plan (Windows `free_item_slots`; waiting items take none); null on Pro. */
        fun freeSlots(snapshot: StoreSnapshot, isPro: Boolean, locked: Collection<String> = WaitingItems.stored): Int? =
            if (isPro) null else maxOf(0, ItemLimit.FREE_ITEMS - ItemLimit.usableCount(snapshot, locked))

        private fun len(s: String) = s.codePointCount(0, s.length)
        fun prefix(s: String, n: Int): String = if (len(s) <= n) s else s.substring(0, s.offsetByCodePoints(0, n))
        private fun suffix(s: String, n: Int): String = if (len(s) <= n) s else s.substring(s.offsetByCodePoints(0, len(s) - n))
        private fun strip(s: String) = PyStrip.strip(s)
        /** A number as shown to the person (the locale's digit grouping). */
        private fun grouped(n: Int): String = java.text.NumberFormat.getIntegerInstance().format(n)

        fun cap(messages: List<String>, t: Txt): List<String> {
            if (messages.size <= MAX_DIAGNOSTICS) return messages
            val extra = messages.size - MAX_DIAGNOSTICS
            return messages.take(MAX_DIAGNOSTICS) + t.plural(R.plurals.import_more_messages, extra, grouped(extra))
        }

        // MARK: normalise (Windows normalise_records)

        internal fun normalise(candidates: List<ImportCandidate>, t: Txt): Pair<List<ImportRow>, List<String>> {
            val rows = ArrayList<ImportRow>()
            val issues = ArrayList<String>()
            val seen = HashMap<Pair<String, String>, Pair<Int, String>>()
            val upgradedRows = ArrayList<Int>()
            fun add(
                number: Int, d: ImportDraft, extra: ImportDraft? = null, web: List<String> = emptyList(),
                base: ImportRowStatus = ImportRowStatus.NEW, decision: ImportDecision = ImportDecision.ADD, reason: String? = null,
            ) {
                rows.add(ImportRow(rows.size, number, d, extra, web, base, decision, reason = reason))
            }
            for ((index, c) in candidates.withIndex()) {
                val number = c.sourceRow ?: (index + 1)
                var d = draft(c)
                if (hasNull(d)) {
                    val m = t.s(R.string.import_workflow_row_null_characters_in_fields, number)
                    issues.add(m); add(number, d, base = ImportRowStatus.SKIPPED_SOURCE, decision = ImportDecision.SKIP, reason = m); continue
                }
                if (d.folder.isNotEmpty()) d = d.copy(folder = stripChars(d.folder.replace('\\', '/'), "/ "))
                d = d.copy(tags = cleanTags(d.tags))
                if (d.kind == ImportDraft.Kind.PASSKEY) {
                    // Windows `passkey_payload`: the vault's own check, before the row is offered. The normaliser's reason
                    // is English, so the person reads only the translated line.
                    if (!passkeyAccepted(d)) {
                        val m = t.s(R.string.import_workflow_row_passkey_could_not, number)
                        issues.add(m); add(number, d, base = ImportRowStatus.SKIPPED_SOURCE, decision = ImportDecision.SKIP, reason = m); continue
                    }
                    add(number, d.copy(title = title(d, number, d.passkey["relying_party_id"] ?: ""), customFields = emptyList(), notes = ""))
                    continue
                }
                d = fitFields(d, number, issues, t)
                when (d.kind) {
                    ImportDraft.Kind.LOGIN -> {
                        val (web, other, upgraded) = webRows(d.urls)
                        var reason = ""
                        if (web.isEmpty()) {
                            reason = t.s(if (d.urls.isEmpty()) R.string.import_workflow_row_login_has_no_website else R.string.import_workflow_row_login_has_no_usable_website, number)
                        } else if (d.password.isEmpty()) {
                            reason = t.s(R.string.import_workflow_row_login_has_no_password, number)
                        } else if (len(d.password) > 4096 || len(d.username) > 512) {
                            val m = t.s(R.string.import_workflow_row_password_or_username_is, number)
                            issues.add(m); add(number, d, base = ImportRowStatus.SKIPPED_SOURCE, decision = ImportDecision.SKIP, reason = m); continue
                        }
                        if (reason.isNotEmpty()) {
                            issues.add(reason)
                            add(number, fitNotes(loginAsNote(d, number), number, issues, t)); continue
                        }
                        if (upgraded) upgradedRows.add(number)
                        for (url in other) {
                            val host = url.split("://").last().split('/', limit = 2).first()
                            val (next, ok) = addField(d, "Other website or app", url, hidden = host.contains('@'))
                            d = next
                            if (!ok) issues.add(t.s(R.string.import_workflow_row_too_many_custom_fields, number))
                        }
                        if (d.totp.isNotEmpty() && totpValue(d.totp) == null) {
                            issues.add(t.s(R.string.import_workflow_row_one_time_password_secret, number))
                            d = addField(d, "One-time password (unrecognised)", d.totp, hidden = true).first.copy(totp = "")
                        }
                        val tag = folderTag(d.folder)
                        if (tag.isNotEmpty()) d = d.copy(tags = cleanTags(d.tags + tag))
                        d = fitNotes(d, number, issues, t)
                        d = d.copy(title = title(d, number, web[0]))
                        val key = web[0] to d.username
                        val first = seen[key]
                        if (first != null) {
                            if (first.second == d.password) {
                                issues.add(t.s(R.string.import_workflow_row_same_account_as_row, number, first.first))
                                add(number, d, web = web, base = ImportRowStatus.DUPLICATE, decision = ImportDecision.SKIP)
                            } else {
                                issues.add(t.s(R.string.import_workflow_row_same_website_and_username, number, first.first))
                                add(number, d, web = web, base = ImportRowStatus.DUPLICATE, decision = ImportDecision.KEEP_BOTH)
                            }
                        } else {
                            seen[key] = number to d.password
                            add(number, d, web = web)
                        }
                    }
                    ImportDraft.Kind.CARD -> {
                        if (d.card.isNotEmpty()) {
                            val problem = cardProblem(d, t)
                            if (problem != null) {
                                issues.add(t.s(R.string.import_workflow_row_card_details_could_not, number, problem))
                                add(number, fitNotes(cardAsNote(d, number), number, issues, t)); continue
                            }
                            d = d.copy(title = title(d, number))
                            val extra = companion(d, d.title, d.customFields)
                            add(number, d.copy(customFields = emptyList()), extra = extra?.let { fitFields(it, number, issues, t) }); continue
                        }
                        var note = fitNotes(cardAsNote(d, number), number, issues, t)
                        note = note.copy(title = title(note, number))
                        add(number, fitFields(note, number, issues, t))
                    }
                    ImportDraft.Kind.IDENTITY -> {
                        val extraFields = ArrayList<ImportCustomField>()
                        val kept = LinkedHashMap<String, String>()
                        var total = 0
                        for (name in d.identity.keys.sorted()) {
                            val value = d.identity[name]!!
                            val limit = IDENTITY_LIMITS[name]
                            if (limit == null || len(value) > limit || total + len(value) > IDENTITY_MAX_TOTAL) {
                                extraFields.add(ImportCustomField(capitalize(name.replace('_', ' ')), prefix(value, MAX_FIELD_VALUE), false))
                                continue
                            }
                            kept[name] = value; total += len(value)
                        }
                        if (extraFields.isNotEmpty()) {
                            val names = extraFields.map { Casefold.fold(it.name) }.toSortedSet().joinToString(", ")
                            issues.add(t.s(R.string.import_workflow_row_identity_values_without_a, number, names))
                        }
                        d = d.copy(identity = kept)
                        d = d.copy(title = title(d, number))
                        var extra = companion(d, d.title, extraFields + d.customFields, notes = d.notes)
                        if (extra != null) extra = fitNotes(extra, number, issues, t)
                        add(number, d, extra = extra?.let { fitFields(it, number, issues, t) })
                    }
                    ImportDraft.Kind.NOTE -> {
                        d = fitNotes(d, number, issues, t)
                        d = d.copy(title = title(d, number))
                        add(number, fitFields(d, number, issues, t))
                    }
                    ImportDraft.Kind.PASSKEY -> Unit // handled above
                }
            }
            if (upgradedRows.isNotEmpty()) {
                val shown = upgradedRows.take(10).joinToString(", ") + if (upgradedRows.size > 10) " ..." else ""
                issues.add(t.plural(R.plurals.import_issue_http_upgraded, upgradedRows.size, upgradedRows.size, shown))
            }
            return rows to issues
        }

        private fun capitalize(s: String): String = if (s.isEmpty()) s else s.substring(0, 1).uppercase() + s.substring(1).lowercase()

        private fun stripChars(s: String, chars: String): String = s.trim { it in chars }

        /** The candidate as a Windows `ImportedRecord`; a non-login's 2FA key becomes a hidden custom field. */
        internal fun draft(c: ImportCandidate): ImportDraft {
            val kind = when (c.kind) {
                ImportCandidate.Kind.LOGIN -> ImportDraft.Kind.LOGIN
                ImportCandidate.Kind.NOTE -> ImportDraft.Kind.NOTE
                ImportCandidate.Kind.CARD -> ImportDraft.Kind.CARD
                ImportCandidate.Kind.IDENTITY -> ImportDraft.Kind.IDENTITY
                ImportCandidate.Kind.PASSKEY -> ImportDraft.Kind.PASSKEY
            }
            var d = ImportDraft(
                kind, title = c.title, username = c.username, password = c.password, notes = c.notes,
                totp = if (kind == ImportDraft.Kind.LOGIN) c.totp else "", urls = c.urls, customFields = c.customFields,
                tags = c.tags, folder = c.folder, favourite = c.favourite, identity = c.identity, card = c.card,
                passkey = if (kind == ImportDraft.Kind.PASSKEY) c.passkey else emptyMap(), modified = c.modified,
            )
            if (kind != ImportDraft.Kind.LOGIN && c.totp.isNotEmpty()) d = addField(d, "One-time password (otpauth)", c.totp, hidden = true).first
            return d
        }

        /**
         * Windows `_keep_totp_as_fields`: on the free plan a login's two-factor key becomes a hidden custom field.
         * Ruling B (owner decisions 2026-11-19, the same on every platform): a key that cannot be kept whole as a field
         * (the login already has [MAX_FIELDS] custom fields, or the key is longer than a field holds, [MAX_FIELD_VALUE])
         * leaves the row exactly as it came in, with the key as the login's own two-factor key: never left out, never
         * written without its key, no field moved to the notes, and not counted as kept hidden.
         */
        internal fun keepTotpAsFields(rows: MutableList<ImportRow>, t: Txt): List<String> {
            var kept = 0
            for (i in rows.indices) {
                val r = totpAsField(rows[i]) ?: continue
                rows[i] = r
                kept++
            }
            if (kept == 0) return emptyList()
            return listOf(t.plural(R.plurals.import_issue_totp_kept, kept, kept))
        }

        /** [r] with its login's two-factor key as a hidden custom field; null when it has none or it cannot be kept whole. */
        internal fun totpAsField(r: ImportRow): ImportRow? {
            if (r.kind != ImportDraft.Kind.LOGIN || r.draft.totp.isEmpty()) return null
            if (r.draft.customFields.size >= MAX_FIELDS || len(r.draft.totp) > MAX_FIELD_VALUE) return null
            val (d, ok) = addField(r.draft, TOTP_FIELD, r.draft.totp, hidden = true)
            return if (ok) r.copy(draft = d.copy(totp = "")) else null
        }

        /** The hidden field a free-plan import keeps a two-factor key in ("Use this item" turns it back into a key). */
        const val TOTP_FIELD = "Two-factor key (needs Pro)"

        // MARK: classify (Windows classify_rows)

        internal fun classify(rows: MutableList<ImportRow>, snap: StoreSnapshot) {
            val logins = HashMap<Pair<String, String>, Pair<String, Map<String, JsonValue>>>()
            val catalog = HashMap<String, Pair<String, Map<String, JsonValue>>>()
            // Passkeys are matched by credential, never by title: two accounts on one site share a title, and
            // replacing the other account's key would lose it.
            val passkeys = HashMap<String, Pair<String, Map<String, JsonValue>>>()
            for (id in snap.itemRecords.keys.sorted()) {
                if (snap.meta[id]?.deleted == true) continue
                val w = (snap.records[id] as? JsonValue.Obj)?.fields ?: continue
                val r = (w["record"] as? JsonValue.Obj)?.fields ?: continue
                val ns = (w["ns"] as? JsonValue.Str)?.v
                if (ns == Namespace.ENTRY.wire && r["kind"] == JsonValue.Str("web")) {
                    val raw = ((r["scope"] as? JsonValue.Obj)?.fields?.get("origin") as? JsonValue.Str)?.v ?: continue
                    val origin = try { Origin.canonicalize(raw) } catch (e: Exception) { continue }
                    val key = origin to ((r["username"] as? JsonValue.Str)?.v ?: "")
                    if (key !in logins) logins[key] = id to r
                } else if (ns == Namespace.ITEM.wire) {
                    val kind = (r["kind"] as? JsonValue.Str)?.v ?: continue
                    if (kind == "passkey") {
                        val pk = passkeyKey((r["payload"] as? JsonValue.Obj)?.fields ?: emptyMap()) ?: continue
                        if (pk !in passkeys) passkeys[pk] = id to r
                        continue
                    }
                    val key = kind + "\u0000" + Casefold.fold((r["title"] as? JsonValue.Str)?.v ?: "")
                    if (key !in catalog) catalog[key] = id to r
                }
            }
            val readOnlyIds = CollectionsModel.readOnlyCollectionIds(snap)
            for (i in rows.indices) {
                val row = rows[i]
                if (row.base == ImportRowStatus.SKIPPED_SOURCE) continue
                if (row.inImportDuplicate) {
                    // A copy kept by an earlier run of the same import is not made again.
                    if (row.decision == ImportDecision.KEEP_BOTH && row.kind == ImportDraft.Kind.LOGIN) {
                        val copy = loginAsNote(row.draft, row.sourceRow).copy(title = prefix("${row.draft.title} (imported copy)", MAX_TITLE))
                        val existing = catalog["note\u0000" + Casefold.fold(copy.title)]
                        if (existing != null && sameItem(existing.second, copy)) rows[i] = row.copy(decision = ImportDecision.SKIP, copySaved = true)
                    }
                    continue
                }
                val target: Pair<String, Map<String, JsonValue>>
                val same: Boolean
                if (row.kind == ImportDraft.Kind.LOGIN) {
                    target = logins[row.origin to row.draft.username] ?: continue
                    same = (target.second["password"] as? JsonValue.Str)?.v == row.draft.password
                } else if (row.kind == ImportDraft.Kind.PASSKEY) {
                    val pk = normalisedPasskey(row.draft)?.let { passkeyKey(it) } ?: continue
                    target = passkeys[pk] ?: continue
                    same = sameItem(target.second, row.draft)
                } else {
                    target = catalog[row.kind.raw + "\u0000" + Casefold.fold(row.title)] ?: continue
                    same = sameItem(target.second, row.draft)
                }
                rows[i] = row.copy(
                    targetId = target.first, targetRecord = JsonValue.Obj(target.second),
                    base = if (same) ImportRowStatus.DUPLICATE else ImportRowStatus.CONFLICT, decision = ImportDecision.SKIP,
                    readOnly = readOnlyIds.isNotEmpty() && CollectionCatalog.memberships(target.first, snap).any { it in readOnlyIds },
                )
            }
        }

        /** (relying party, credential id) of a passkey payload, or null when either is missing. */
        private fun passkeyKey(p: Map<String, JsonValue>): String? {
            val rp = Casefold.fold(((p["relying_party_id"] as? JsonValue.Str)?.v ?: "").trim())
            val cred = (p["credential_id"] as? JsonValue.Str)?.v ?: ""
            return if (rp.isEmpty() || cred.isEmpty()) null else rp + "\u0000" + cred
        }

        private fun sameItem(stored: Map<String, JsonValue>, d: ImportDraft): Boolean {
            val p = (stored["payload"] as? JsonValue.Obj)?.fields ?: emptyMap()
            return when (d.kind) {
                ImportDraft.Kind.NOTE ->
                    ((p["body"] as? JsonValue.Str)?.v ?: "") == d.notes && (p["fields"] ?: JsonValue.Arr(emptyList())) == fieldsJson(d.customFields)
                ImportDraft.Kind.CARD -> {
                    val wanted = normalisedCard(d) ?: emptyMap()
                    listOf("number", "expiry", "cardholder").all { (p[it] ?: JsonValue.Str("")) == (wanted[it] ?: JsonValue.Str("")) }
                }
                ImportDraft.Kind.IDENTITY -> (p - "template_id") == d.identity.mapValues { JsonValue.Str(it.value) }
                // Windows: the same passkey is the same relying party, credential id and user handle.
                ImportDraft.Kind.PASSKEY -> {
                    val wanted = normalisedPasskey(d) ?: emptyMap()
                    listOf("relying_party_id", "credential_id", "user_handle").all { (p[it] ?: JsonValue.Str("")) == (wanted[it] ?: JsonValue.Str("")) }
                }
                ImportDraft.Kind.LOGIN -> false
            }
        }

        // MARK: Windows helpers

        /** Windows `_web_url`: (canonical origin, upgraded from http), or null when the text is not a website. */
        internal fun webUrl(value: String): Pair<String, Boolean>? {
            var text = strip(value)
            if (text.isEmpty() || text.codePoints().anyMatch { PyStrip.isSpace(it) } || len(text) > 2048) return null
            if (!text.contains("://")) {
                val host = text.split('/', limit = 2).first()
                if (!host.contains('.') || host.startsWith(".") || host.contains('@')) return null
                text = "https://$text"
            }
            val sep = text.indexOf("://")
            if (sep < 0) return null
            val scheme = text.substring(0, sep).lowercase()
            val rest = text.substring(sep + 3)
            val netloc = rest.takeWhile { it != '/' && it != '?' && it != '#' }
            if (netloc.contains('@')) return null
            var host = netloc.lowercase()
            val close = host.indexOf(']')
            if (host.startsWith("[") && close > 0) host = host.substring(1, close) else if (host.contains(':')) host = host.substring(0, host.indexOf(':'))
            var upgraded = false
            if (scheme == "http" && host !in setOf("localhost", "127.0.0.1", "::1")) { text = "https://$rest"; upgraded = true }
            val origin = try {
                Origin.canonicalize(Origin.originOf(text))
            } catch (e: Exception) {
                return null
            }
            return origin to upgraded
        }

        /** Windows `_web_rows`: (website origins, at most 20; other addresses; any upgraded). */
        internal fun webRows(urls: List<String>): Triple<List<String>, List<String>, Boolean> {
            val rows = ArrayList<String>()
            val other = ArrayList<String>()
            var upgradedAny = false
            for (url in urls) {
                val w = webUrl(url)
                if (w == null) { other.add(url); continue }
                upgradedAny = upgradedAny || w.second
                if (w.first !in rows) rows.add(w.first)
            }
            if (rows.size > MAX_WEB_URLS) { other.addAll(rows.subList(MAX_WEB_URLS, rows.size)); return Triple(rows.take(MAX_WEB_URLS), other, upgradedAny) }
            return Triple(rows, other, upgradedAny)
        }

        /**
         * Windows `_web_page` (2026-10-29): the full page address of a website URL whose origin is [origin], or null
         * when it is just the site. Same upgrade rules as [webUrl]; `normalize_url` form (no fragment).
         */
        internal fun webPage(value: String, origin: String): String? {
            var text = strip(value)
            if (!text.contains("://")) text = "https://$text"
            if (text.length >= 7 && text.substring(0, 7).lowercase() == "http://" && !origin.startsWith("http://")) {
                text = "https://" + text.substring(7)
            }
            val page = try {
                Origin.normalizeUrl(text).takeIf { Origin.canonicalize(Origin.originOf(it)) == origin }
            } catch (e: Exception) {
                null
            } ?: return null
            return if (page == origin || page == "$origin/") null else page
        }

        /**
         * Windows `_web_rows` page rows: the full addresses of [urls] (deduplicated) on one of [origins]. They are
         * stored as `starts_with` rows after the exact-origin rows, so they match only pages those rows already match.
         */
        internal fun webPages(urls: List<String>, origins: List<String>): List<String> {
            val out = ArrayList<String>()
            for (url in urls) {
                val origin = webUrl(url)?.first ?: continue
                if (origin !in origins) continue
                val page = webPage(url, origin) ?: continue
                if (page !in out) out.add(page)
            }
            return out
        }

        private fun urlRow(url: String, match: String): JsonValue =
            JsonValue.Obj(linkedMapOf("url" to JsonValue.Str(url), "match" to JsonValue.Str(match)))

        internal fun urlRows(origins: List<String>, pages: List<String> = emptyList()): JsonValue =
            JsonValue.Arr(
                (origins.map { urlRow(it, "exact_origin") } + pages.map { urlRow(it, "starts_with") }).take(MAX_WEB_URLS),
            )

        /** Windows `_add_field`: the draft, and false when the field did not fit whole. */
        internal fun addField(d: ImportDraft, name: String, value: String, hidden: Boolean): Pair<ImportDraft, Boolean> {
            if (value.isEmpty()) return d to true
            if (d.customFields.size >= MAX_FIELDS) return d to false
            val f = ImportCustomField(prefix(name, MAX_FIELD_NAME), prefix(value, MAX_FIELD_VALUE), hidden)
            return d.copy(customFields = d.customFields + f) to (len(value) <= MAX_FIELD_VALUE)
        }

        /** Windows `_fit_notes`: notes past the vault limit move into "Notes (continued N)" fields. */
        internal fun fitNotes(d: ImportDraft, number: Int, issues: MutableList<String>, t: Txt, limit: Int = MAX_NOTE_BODY): ImportDraft {
            if (len(d.notes) <= limit) return d
            var overflow = d.notes.substring(d.notes.offsetByCodePoints(0, limit))
            val fields = d.customFields.toMutableList()
            var part = 1
            while (overflow.isNotEmpty() && fields.size < MAX_FIELDS) {
                fields.add(ImportCustomField("Notes (continued $part)", prefix(overflow, MAX_FIELD_VALUE), false))
                overflow = if (len(overflow) <= MAX_FIELD_VALUE) "" else overflow.substring(overflow.offsetByCodePoints(0, MAX_FIELD_VALUE))
                part++
            }
            if (overflow.isNotEmpty()) {
                issues.add(t.plural(R.plurals.import_issue_notes_overflow, len(overflow), number, len(overflow)))
            }
            return d.copy(notes = prefix(d.notes, limit), customFields = fields)
        }

        /** Windows `_fit_fields`: at most 50 fields, 100-character names, 4,096-character values. */
        internal fun fitFields(d: ImportDraft, number: Int, issues: MutableList<String>, t: Txt): ImportDraft =
            d.copy(
                customFields = d.customFields.take(MAX_FIELDS).map { f ->
                    val name = prefix(f.name, MAX_FIELD_NAME)
                    var value = f.value
                    if (len(value) > MAX_FIELD_VALUE) {
                        issues.add(t.plural(R.plurals.import_issue_field_shortened, MAX_FIELD_VALUE, number, name, MAX_FIELD_VALUE))
                        value = prefix(value, MAX_FIELD_VALUE)
                    }
                    ImportCustomField(name, value, f.hidden)
                },
            )

        private fun hasNull(d: ImportDraft): Boolean {
            val values = listOf(d.title, d.username, d.password, d.notes, d.totp, d.folder) + d.urls + d.identity.values + d.card.values + d.passkey.values +
                d.customFields.flatMap { listOf(it.name, it.value) }
            return values.any { it.contains('\u0000') }
        }

        /** Windows `_folder_tag`: "Work / Sub", the last 40 characters. */
        internal fun folderTag(folder: String): String {
            val text = folder.replace('\\', '/').split('/').map { strip(it) }.filter { it.isNotEmpty() }.joinToString(" / ")
            return strip(suffix(text, MAX_TAG_LENGTH))
        }

        /** Windows `_clean_tags`: stripped, 40 characters, no repeats, at most 20. */
        internal fun cleanTags(tags: List<String>): List<String> {
            val out = ArrayList<String>()
            for (tag in tags) {
                val text = prefix(strip(tag), MAX_TAG_LENGTH)
                if (text.isNotEmpty() && text !in out) out.add(text)
            }
            return out.take(MAX_TAGS)
        }

        /** Windows `_title`: the title, else the fallback, username or first address, at most 512 characters. */
        internal fun title(d: ImportDraft, number: Int, fallback: String = ""): String {
            val raw = listOf(d.title, fallback, d.username, d.urls.firstOrNull() ?: "").firstOrNull { it.isNotEmpty() } ?: "Imported row $number"
            val text = prefix(strip(raw), MAX_TITLE)
            return text.ifEmpty { "Imported row $number" }
        }

        /** The vault `totp` object for an `otpauth://` URI, or null when it is not valid (Windows `totp_dict`). */
        internal fun totpValue(uri: String): JsonValue? {
            if (uri.isEmpty()) return null
            val c = try {
                Totp.parseOtpauthUri(uri)
            } catch (e: Exception) {
                return null
            }
            return JsonValue.Obj(
                linkedMapOf(
                    "secret" to JsonValue.Str(c.secret), "algorithm" to JsonValue.Str(c.algorithm),
                    "digits" to JsonValue.Int(c.digits.toLong()), "period" to JsonValue.Int(c.period.toLong()),
                ),
            )
        }

        private fun fieldsJson(fields: List<ImportCustomField>): JsonValue = JsonValue.Arr(
            fields.map {
                JsonValue.Obj(linkedMapOf("name" to JsonValue.Str(it.name), "value" to JsonValue.Str(it.value), "hidden" to JsonValue.Bool(it.hidden)))
            },
        )

        /** Windows `_login_as_note`: a secure note keeping every value of a login. */
        internal fun loginAsNote(d: ImportDraft, number: Int): ImportDraft {
            val fields = ArrayList<ImportCustomField>()
            for ((i, url) in d.urls.withIndex()) fields.add(ImportCustomField(if (i == 0) "Website" else "Website ${i + 1}", prefix(url, MAX_FIELD_VALUE), false))
            if (d.username.isNotEmpty()) fields.add(ImportCustomField("Username", prefix(d.username, MAX_FIELD_VALUE), false))
            if (d.password.isNotEmpty()) fields.add(ImportCustomField("Password", prefix(d.password, MAX_FIELD_VALUE), true))
            if (d.totp.isNotEmpty()) fields.add(ImportCustomField("One-time password (otpauth)", prefix(d.totp, MAX_FIELD_VALUE), true))
            fields.addAll(d.customFields)
            return ImportDraft(
                ImportDraft.Kind.NOTE, title = title(d, number), notes = d.notes, customFields = fields.take(MAX_FIELDS),
                tags = d.tags, folder = d.folder, favourite = d.favourite,
            )
        }

        /** Windows `_card_as_note`. */
        private fun cardAsNote(d: ImportDraft, number: Int): ImportDraft {
            val labels = listOf(
                Triple("cardholder", "Cardholder", false), Triple("number", "Card number", true), Triple("expiry", "Expiry", false),
                Triple("cvv", "Security code", true), Triple("pin", "PIN", true), Triple("brand", "Brand", false),
            )
            val fields = labels.mapNotNull { (key, label, hidden) -> d.card[key]?.takeIf { it.isNotEmpty() }?.let { ImportCustomField(label, it, hidden) } } +
                d.customFields
            return ImportDraft(
                ImportDraft.Kind.NOTE, title = title(d, number), notes = d.notes, customFields = fields.take(MAX_FIELDS),
                tags = d.tags, folder = d.folder, favourite = d.favourite,
            )
        }

        /** Windows `_companion`: the "extra details" note for values a card or identity cannot hold. */
        private fun companion(d: ImportDraft, title: String, fields: List<ImportCustomField>, notes: String = ""): ImportDraft? {
            if (fields.isEmpty() && notes.isEmpty()) return null
            return ImportDraft(
                ImportDraft.Kind.NOTE, title = prefix("$title (extra details)", MAX_TITLE), notes = notes,
                customFields = fields.take(MAX_FIELDS), tags = d.tags, folder = d.folder,
            )
        }

        /** Windows `card_payload` before validation: a `MM/20YY` expiry becomes `MM/YY`. */
        private fun cardFields(d: ImportDraft): Map<String, JsonValue> {
            var expiry = d.card["expiry"] ?: ""
            val parts = expiry.split('/', limit = 2)
            if (parts.size == 2 && parts[1].length == 4 && parts[1].startsWith("20")) expiry = parts[0] + "/" + parts[1].substring(2)
            return linkedMapOf(
                "cardholder" to JsonValue.Str(d.card["cardholder"] ?: ""), "number" to JsonValue.Str(d.card["number"] ?: ""),
                "expiry" to JsonValue.Str(expiry), "cvv" to JsonValue.Str(d.card["cvv"] ?: ""), "pin" to JsonValue.Str(d.card["pin"] ?: ""),
                "notes" to JsonValue.Str(d.notes),
            )
        }

        private fun probeCard(d: ImportDraft): JsonValue = Normalise.normalForm(
            Namespace.ITEM,
            JsonValue.Obj(
                linkedMapOf(
                    "id" to JsonValue.Str("00000000-0000-4000-8000-000000000000"), "kind" to JsonValue.Str("card"),
                    "title" to JsonValue.Str("card"), "created_at" to JsonValue.Int(0), "updated_at" to JsonValue.Int(0),
                    "payload" to JsonValue.Obj(cardFields(d)),
                ),
            ),
        )

        private fun normalisedCard(d: ImportDraft): Map<String, JsonValue>? = try {
            ((probeCard(d) as? JsonValue.Obj)?.fields?.get("payload") as? JsonValue.Obj)?.fields
        } catch (e: Exception) {
            null
        }

        private fun cardProblem(d: ImportDraft, t: Txt): String? = try {
            probeCard(d)
            null
        } catch (e: NormaliseException) {
            if (e.kind == NormaliseException.Kind.REJECTED) e.detail else e.kind.name
        } catch (e: Exception) {
            t.s(R.string.import_card_unreadable)
        }

        /** The skipped-source line in the person's language when the core named it ([ImportSkip.code]). */
        internal fun skipText(skip: ImportSkip, t: Txt): String = when {
            skip.code == CxfImport.SKIPPED_TYPES && skip.args.size == 2 -> {
                val count = skip.args[0].toIntOrNull() ?: 0
                t.plural(R.plurals.import_cxf_skipped_types, count, count, skip.args[1])
            }
            else -> skip.message
        }

        /** Windows `passkey_payload` before validation: the payload keys and empty notes. */
        private fun passkeyFields(d: ImportDraft): Map<String, JsonValue> {
            val out = LinkedHashMap<String, JsonValue>()
            for (key in CxfImport.PASSKEY_KEYS) d.passkey[key]?.let { out[key] = JsonValue.Str(it) }
            out["notes"] = JsonValue.Str("")
            return out
        }

        private fun probePasskey(d: ImportDraft): JsonValue = Normalise.normalForm(
            Namespace.ITEM,
            JsonValue.Obj(
                linkedMapOf(
                    "id" to JsonValue.Str("00000000-0000-4000-8000-000000000000"), "kind" to JsonValue.Str("passkey"),
                    "title" to JsonValue.Str("passkey"), "created_at" to JsonValue.Int(0), "updated_at" to JsonValue.Int(0),
                    "payload" to JsonValue.Obj(passkeyFields(d)),
                ),
            ),
        )

        private fun normalisedPasskey(d: ImportDraft): Map<String, JsonValue>? = try {
            ((probePasskey(d) as? JsonValue.Obj)?.fields?.get("payload") as? JsonValue.Obj)?.fields
        } catch (e: Exception) {
            null
        }

        /** True when the passkey is complete and the vault's normaliser takes it. */
        private fun passkeyAccepted(d: ImportDraft): Boolean {
            val required = listOf("relying_party_id", "credential_id", "private_key", "algorithm")
            if (required.any { d.passkey[it].isNullOrEmpty() }) return false
            return try {
                probePasskey(d)
                true
            } catch (e: Exception) {
                false
            }
        }

        private fun payload(d: ImportDraft): Map<String, JsonValue> = when (d.kind) {
            ImportDraft.Kind.CARD -> cardFields(d)
            ImportDraft.Kind.PASSKEY -> passkeyFields(d)
            ImportDraft.Kind.IDENTITY -> d.identity.mapValues { JsonValue.Str(it.value) }
            else -> linkedMapOf("body" to JsonValue.Str(d.notes), "fields" to fieldsJson(d.customFields))
        }

        /** The live web login with this canonical origin and exactly this username (desktop `_web_login_match`). */
        fun match(origin: String, username: String, snapshot: StoreSnapshot): String? {
            for (id in snapshot.itemRecords.keys.sorted()) {
                if (snapshot.meta[id]?.deleted == true) continue
                val w = (snapshot.records[id] as? JsonValue.Obj)?.fields ?: continue
                if (w["ns"] != JsonValue.Str(Namespace.ENTRY.wire)) continue
                val r = (w["record"] as? JsonValue.Obj)?.fields ?: continue
                if (r["kind"] != JsonValue.Str("web")) continue
                val raw = ((r["scope"] as? JsonValue.Obj)?.fields?.get("origin") as? JsonValue.Str)?.v ?: continue
                val canonical = try { Origin.canonicalize(raw) } catch (e: Exception) { continue }
                if (canonical == origin && (r["username"] as? JsonValue.Str)?.v == username) return id
            }
            return null
        }

        /** (canonical origin, username) of the live web login stored as [id], what [match] compares; null for anything else. */
        private fun webLoginKey(id: String, wrapper: JsonValue?, snapshot: StoreSnapshot): Pair<String, String?>? {
            if (CollectionStates.isReserved(id, wrapper) || snapshot.meta[id]?.deleted == true) return null
            val w = (wrapper as? JsonValue.Obj)?.fields ?: return null
            if (w["ns"] != JsonValue.Str(Namespace.ENTRY.wire)) return null
            val r = (w["record"] as? JsonValue.Obj)?.fields ?: return null
            if (r["kind"] != JsonValue.Str("web")) return null
            val raw = ((r["scope"] as? JsonValue.Obj)?.fields?.get("origin") as? JsonValue.Str)?.v ?: return null
            val canonical = try { Origin.canonicalize(raw) } catch (e: Exception) { return null }
            return canonical to (r["username"] as? JsonValue.Str)?.v
        }

        /**
         * Rules 1-3: groups the web logins of [rows] by (canonical origin, username) with their live vault entry (the
         * target [classify] found on the group's first row). A group with two or more distinct passwords is a conflict;
         * its rows get its id. A password already in the entry's history is not a new option (it is kept already), so
         * importing the same file twice asks nothing: those rows, and rows equal to the entry, are duplicates. A view-only
         * entry is never changed, so its group keeps today's rows.
         */
        internal fun conflictGroups(rows: MutableList<ImportRow>): List<ImportConflict> {
            val groups = LinkedHashMap<Pair<String, String>, MutableList<Int>>()
            for (i in rows.indices) {
                val r = rows[i]
                if (r.kind != ImportDraft.Kind.LOGIN || r.base == ImportRowStatus.SKIPPED_SOURCE || r.webUrls.isEmpty()) continue
                groups.getOrPut(r.origin to r.draft.username) { ArrayList() }.add(i)
            }
            val out = ArrayList<ImportConflict>()
            for ((key, members) in groups) {
                val first = rows[members.first()]
                if (first.readOnly) continue
                val stored = if (first.targetId != null) (first.targetRecord as? JsonValue.Obj)?.fields else null
                val vaultPw = (stored?.get("password") as? JsonValue.Str)?.v
                val history = stored?.let { historyPasswords(it) } ?: emptySet()
                val options = ArrayList<ConflictOption>()
                if (stored != null && vaultPw != null) options.add(ConflictOption(vaultPw, true, emptyList(), vaultDate(stored)))
                for (i in members) {
                    val r = rows[i]
                    val pw = r.draft.password
                    if (stored != null && pw != vaultPw && pw in history) continue
                    val k = options.indexOfFirst { it.password == pw }
                    if (k < 0) {
                        options.add(ConflictOption(pw, false, listOf(r.id), r.draft.modified))
                    } else {
                        val o = options[k]
                        options[k] = o.copy(rowIds = o.rowIds + r.id, date = newest(o.date, r.draft.modified))
                    }
                }
                if (options.size < 2) {
                    // One password: plain duplicates. Rows equal to the entry or already in its history are skipped.
                    if (stored != null) {
                        for (i in members) {
                            val r = rows[i]
                            if (r.draft.password == vaultPw || r.draft.password in history) {
                                rows[i] = r.copy(base = ImportRowStatus.DUPLICATE, decision = ImportDecision.SKIP)
                            }
                        }
                    }
                    continue
                }
                val id = out.size
                for (i in members) rows[i] = rows[i].copy(conflict = id)
                out.add(
                    ImportConflict(
                        id, key.first, key.second, first.title, if (stored != null) first.targetId else null, first.targetRecord,
                        members.map { rows[it].id }, options, ImportConflict.defaultPick(options),
                    ),
                )
            }
            return out
        }

        private fun newest(a: Long?, b: Long?): Long? = if (a == null) b else if (b == null) a else maxOf(a, b)

        /** Rule 10: a created_at in seconds from a source date; none (or not positive) is [now], never later than [now]. */
        internal fun sourceCreatedAt(date: Long?, now: Long): Long = if (date == null || date <= 0) now else minOf(date, now)

        /**
         * Rule 2: when the entry's current password was set. An entry that came from an import (a `from-*` tag) keeps
         * the source date of its password in `created_at` (rule 10); any other: its latest history entry, else its own dates.
         */
        internal fun vaultDate(r: Map<String, JsonValue>): Long? {
            val tags = (r["tags"] as? JsonValue.Arr)?.items ?: emptyList()
            if (tags.any { (it as? JsonValue.Str)?.v?.startsWith("from-") == true }) {
                val created = (r["created_at"] as? JsonValue.Int)?.v
                if (created != null && created > 0) return created
            }
            val first = ((r["password_history"] as? JsonValue.Arr)?.items?.firstOrNull() as? JsonValue.Obj)?.fields
            val changed = first?.let { (it["changed_at"] ?: it["replaced_at"]) as? JsonValue.Int }?.v
            return changed ?: (r["updated_at"] as? JsonValue.Int)?.v ?: (r["created_at"] as? JsonValue.Int)?.v
        }

        private fun historyPasswords(r: Map<String, JsonValue>): Set<String> =
            ((r["password_history"] as? JsonValue.Arr)?.items ?: emptyList())
                .mapNotNull { ((it as? JsonValue.Obj)?.fields?.get("password") as? JsonValue.Str)?.v }.toSet()

        private fun historyEntry(password: String, at: Long): JsonValue =
            JsonValue.Obj(linkedMapOf("password" to JsonValue.Str(password), "changed_at" to JsonValue.Int(at)))

        /**
         * [stored] with [older] (newest first) put in front of its `password_history` at [now], leaving out the current
         * password and any already there; at most [HISTORY_LIMIT] (the oldest dropped).
         */
        internal fun withHistory(stored: Map<String, JsonValue>, older: List<String>, now: Long): MutableMap<String, JsonValue> {
            val record = LinkedHashMap(stored)
            val current = (stored["password"] as? JsonValue.Str)?.v
            val existing = (record["password_history"] as? JsonValue.Arr)?.items ?: emptyList()
            val have = historyPasswords(record)
            val added = older.filter { it.isNotEmpty() && it != current && it !in have }.distinct()
            if (added.isEmpty()) return record
            record["password_history"] = JsonValue.Arr((added.map { historyEntry(it, now) } + existing).take(HISTORY_LIMIT))
            return record
        }

        /** [stored] with [password] replaced; the old one goes to the front of `password_history` (at most [HISTORY_LIMIT]). */
        fun withNewPassword(stored: Map<String, JsonValue>, password: String, now: Long): MutableMap<String, JsonValue> {
            val record = LinkedHashMap(stored)
            val history = ((record["password_history"] as? JsonValue.Arr)?.items ?: emptyList()).toMutableList()
            history.add(
                0,
                JsonValue.Obj(linkedMapOf("password" to (stored["password"] as? JsonValue.Str ?: JsonValue.Str("")), "changed_at" to JsonValue.Int(now))),
            )
            record["password_history"] = JsonValue.Arr(history.take(HISTORY_LIMIT))
            record["password"] = JsonValue.Str(password)
            record["updated_at"] = JsonValue.Int(now)
            val created = record["created_at"]
            if (created is JsonValue.Int && created.v > now) record["created_at"] = JsonValue.Int(now)
            return record
        }

        /** Normalises and wraps the record as the editor does; the record id, or null when refused or a new id collides. */
        private fun put(record: Map<String, JsonValue>, ns: Namespace, records: MutableMap<String, JsonValue>, isNew: Boolean = false): String? {
            val normal = try {
                Normalise.normalForm(ns, JsonValue.Obj(record))
            } catch (e: Exception) {
                return null
            }
            val id = ((normal as? JsonValue.Obj)?.fields?.get("id") as? JsonValue.Str)?.v ?: return null
            if (isNew && records[id] != null) return null
            records[id] = Wrapper.make(ns, normal)
            return id
        }
    }
}
