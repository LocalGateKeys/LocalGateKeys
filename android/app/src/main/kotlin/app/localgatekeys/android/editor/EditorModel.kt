package app.localgatekeys.android.editor

import app.localgatekeys.android.R
import app.localgatekeys.android.collections.CollectionsModel
import app.localgatekeys.android.i18n.Txt
import androidx.annotation.StringRes
import app.localgatekeys.android.pro.ItemLimit
import app.localgatekeys.android.pro.WaitingItems
import app.localgatekeys.android.pro.ProFeatures
import app.localgatekeys.android.vault.TotpLockVault
import app.localgatekeys.android.vault.TotpLockVaultException
import app.localgatekeys.android.vault.TotpState
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.engine.VersionVector
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.Origin
import app.localgatekeys.core.records.NormaliseException
import app.localgatekeys.core.records.PasswordHistory
import app.localgatekeys.core.records.SyncMeta
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionCatalogException
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.IconStates
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.ReadOnlyCollectionException
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.totp.Totp
import app.localgatekeys.core.totp.TotpConfig
import app.localgatekeys.core.totp.TotpException
import app.localgatekeys.core.totp.TotpLock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class SaveResult { SAVED, UNCHANGED, NEEDS_PRO, NEEDS_PUNYCODE, INVALID, FAILED }

/** What the editor shows. [values] holds the form, secrets included: [toString] names the fields only. */
data class EditorState(
    val values: Map<String, String>,
    val error: String? = null,
    val needsPunycode: Boolean = false,
    /** Inline error for the 2FA secret field. */
    val totpError: String? = null,
    /** Inline error for the Website field (`WebsiteInput` wording, never the normaliser's). */
    val websiteError: String? = null,
    /** Inline error for the Amount field. */
    val amountError: String? = null,
    /** [totpError] is the "needs Pro" message (compared by this flag, never by its translated text). */
    val totpErrorIsPro: Boolean = false,
    val showUpgrade: Boolean = false,
    /** Delete found the item gone already (a sync removed it): the screen says so and closes. */
    val alreadyRemoved: Boolean = false,
    /** The Custom fields section's rows (contract 2026-11-18 F4), secrets included. */
    val customFields: List<CustomFieldRow> = emptyList(),
    /** Inline errors under custom field rows, by row key. */
    val customFieldErrors: Map<Long, CustomFieldProblem> = emptyMap(),
    /** More custom fields than a record holds (at most [CustomFields.MAX_ROWS]). */
    val customFieldsTooMany: Boolean = false,
    /**
     * 2FA lock (spec 2026-12-02 section 4): the stored 2FA secret is sealed and is kept as it is ("2FA set up (locked)")
     * unless a new one is typed or it is removed. Never re-saved from the text field.
     */
    val totpSealedKept: Boolean = false,
    /** The save needs the 2FA password first (a new 2FA secret while the 2FA lock is on and codes are locked). */
    val totpNeedsUnlock: Boolean = false,
    /**
     * The locks whose password the save still needs, asked for in turn (spec section 8: a shared collection's lock is
     * named with the collection); empty: the personal lock.
     */
    val totpUnlockScopes: List<app.localgatekeys.android.vault.TotpScope> = emptyList(),
    /** The save was refused because the stored item changed since the editor opened it: "Keep my edits" is offered. */
    val staleEdits: Boolean = false,
    /** A note above the form that is not an error ("Keep my edits" was done). */
    val notice: String? = null,
) {
    override fun toString(): String =
        "EditorState(fields=${values.keys.sorted()}, error=${error != null}, needsPunycode=$needsPunycode, " +
            "totpError=${totpError != null}, websiteError=${websiteError != null}, amountError=${amountError != null}, " +
            "showUpgrade=$showUpgrade, alreadyRemoved=$alreadyRemoved, customFields=${customFields.size}, " +
            "customFieldErrors=${customFieldErrors.size})"
}

/**
 * The editor's Collections row (sub-plan 07): the catalog and the item's memberships as the picker shows them, read once
 * by [EditorModel.loadCollections]. [isReadOnly]: the item is in a collection shared with this vault as view only, so
 * every save or delete is refused.
 */
data class EditorCollections(
    val collections: List<CollectionCatalog.Collection> = emptyList(),
    /** View only here: the picker shows them locked. */
    val readOnly: Set<String> = emptySet(),
    /** The picked collection ids (ids this phone does not know included, untouched). */
    val picked: Set<String> = emptySet(),
    val isReadOnly: Boolean = false,
) {
    /** The picked collections' names, in catalog order; ids this phone does not know are not shown. */
    val pickedNames: List<String> get() = collections.filter { it.id in picked }.map { it.name }

    override fun toString(): String = "EditorCollections(collections=${collections.size}, picked=${picked.size}, isReadOnly=$isReadOnly)"
}

/**
 * Create, edit and delete one record. Records go through core `Normalise.normalForm` and `Wrapper.make` and are
 * committed through the store; deletes write a `SyncMeta` tombstone. Port of `EditorModel` in
 * `ios/App/Editor/EditorModel.swift`. [save] and [delete] read and write the store: call them off the main thread.
 *
 * [existing] null: a new item of [kind]; otherwise the item's own kind wins. [isPro] is read at save time.
 */
class EditorModel(
    private val store: ItemStore,
    existing: VaultItem?,
    kind: EditorKind,
    private val isPro: () -> Boolean,
    private val clock: UnixClock,
    private val random: RandomSource,
    private val t: Txt,
    /** A restored draft's form (EditorDraft): shown instead of the record's values. */
    initialValues: Map<String, String>? = null,
    /** A restored draft's custom fields (EditorDraft.fields); null: the record's own rows. */
    initialFields: List<CustomFieldRow>? = null,
    /**
     * 2FA lock (spec 2026-12-02 section 2): a new or changed 2FA setup and the stored one it replaces to the dict to
     * store, sealed while the lock is on; throws [TotpLockVaultException] LOCKED while
     * codes are locked. Default: the open vault's lock.
     */
    private val sealTotp: (Map<String, JsonValue>, Map<String, JsonValue>?) -> Map<String, JsonValue> = { t, previous ->
        TotpLockVault.current?.sealForSave(t, previous) ?: t
    },
) {
    val kind: EditorKind = existing?.let { EditorKind.of(it.kind) } ?: kind
    val isNew: Boolean = existing == null
    private val id: String? = existing?.id

    /**
     * The item waits for Pro (contract 2026-12-01 L4): the editor is refused. Nothing of the record is loaded into the
     * form (no secret reaches the screen) and [save] writes nothing.
     */
    val waiting: Boolean = id != null && (existing?.locked == true || WaitingItems.isWaiting(id))

    /** The record as stored, untouched, so an unchanged save writes nothing (none for a [waiting] item). */
    private var original: Map<String, JsonValue>? = existing?.record?.takeUnless { waiting }

    /** The stored record this form edits ([original], then what the last save stored): checked at [save]. */
    private var expected: Map<String, JsonValue>? = original

    private var nextFieldKey = 0L

    private fun row(name: String, value: String, hidden: Boolean) = CustomFieldRow(nextFieldKey++, name, value, hidden)

    /** The custom fields as stored ([CustomFields.json]): a save that leaves them so keeps the record's own list as it is. */
    private var storedFields: JsonValue.Arr =
        CustomFields.json(CustomFields.stored(original, this.kind == EditorKind.WEB).map { (n, v, h) -> CustomFieldRow(0, n, v, h) })

    /**
     * A login that is view only on phones (or has a rule this phone does not know): its secrets stay masked in the
     * editor, so they can be replaced but not revealed or selected and copied (access rules, scan A-H3).
     */
    val secretsViewOnly: Boolean = existing?.takeIf { it.isLogin }?.let {
        val e = app.localgatekeys.android.access.AccessGate.effective(it.record)
        e.phoneView || e.unknownRule
    } ?: false

    /** The stored 2FA secret is behind the 2FA lock. */
    private val originalSealed: Boolean
        get() = original?.let { TotpLock.isSealed(TotpState.setupOf(it)) } == true

    private val _state = MutableStateFlow(
        EditorState(
            initialValues ?: original?.let { values(it, this.kind) } ?: this.kind.defaults(),
            customFields = initialFields?.take(CustomFields.MAX_ROWS)?.map { row(it.name, it.value, it.hidden) }
                ?: CustomFields.stored(original, this.kind == EditorKind.WEB).map { (n, v, h) -> row(n, v, h) },
            totpSealedKept = originalSealed,
        ),
    )
    val state: StateFlow<EditorState> = _state.asStateFlow()

    /** The form as the record (or a new item) starts, before a restored draft: what [hasChanges] compares with. */
    private var baseValues: Map<String, String> = original?.let { values(it, this.kind) } ?: this.kind.defaults()
    private var baseFields: List<Triple<String, String, Boolean>> = CustomFields.stored(original, this.kind == EditorKind.WEB)

    /**
     * The form, its custom fields or the picked collections differ from the record as stored (a restored draft that
     * does counts): leaving should ask before the edits and the draft are thrown away.
     */
    val hasChanges: Boolean get() = _state.value.let { s ->
        kind.fields.any { (s.values[it.key] ?: "") != (baseValues[it.key] ?: "") } ||
            s.customFields.map { Triple(it.name, it.value, it.hidden) } != baseFields ||
            s.totpSealedKept != originalSealed
    } || membershipsChanged

    /** The stored sealed 2FA secret is kept ("2FA set up (locked)"); typing a new secret replaces it. */
    val totpSealedKept: Boolean get() = _state.value.totpSealedKept

    /** "Remove" on "2FA set up (locked)": the save drops the sealed secret (no 2FA password needed). */
    /**
     * One lock of [EditorState.totpUnlockScopes] was unlocked: the next locked one is asked for; once none is left the
     * message clears (Save again).
     */
    fun totpUnlocked(lock: app.localgatekeys.android.vault.TotpLockState = app.localgatekeys.android.vault.TotpLockState.shared) =
        _state.update { s ->
            val left = s.totpUnlockScopes.filter { !lock.isUnlocked(it.stateKey) }
            if (left.isEmpty()) {
                s.copy(totpError = null, totpNeedsUnlock = false, totpUnlockScopes = emptyList(), error = null)
            } else {
                s.copy(totpUnlockScopes = left)
            }
        }

    fun removeSealedTotp() = _state.update { it.copy(totpSealedKept = false, totpError = null, totpNeedsUnlock = false) }

    val values: Map<String, String> get() = _state.value.values
    val error: String? get() = _state.value.error
    val needsPunycode: Boolean get() = _state.value.needsPunycode
    val totpError: String? get() = _state.value.totpError
    val totpErrorIsPro: Boolean get() = _state.value.totpErrorIsPro
    val websiteError: String? get() = _state.value.websiteError
    val amountError: String? get() = _state.value.amountError
    val showUpgrade: Boolean get() = _state.value.showUpgrade
    val alreadyRemoved: Boolean get() = _state.value.alreadyRemoved

    val titleKey: String get() = if (kind == EditorKind.WEB) "label" else "title"

    private val _collections = MutableStateFlow(EditorCollections())

    /** The Collections row ([loadCollections]); a save writes the memberships in the same commit as the record. */
    val collections: StateFlow<EditorCollections> = _collections.asStateFlow()
    private var collectionsLoaded = false
    private var originalMemberships: Set<String> = emptySet()

    /** Every kind with an editor gets the Collections row (logins included). */
    val offersCollections: Boolean get() = true

    private val membershipsChanged: Boolean get() = _collections.value.picked != originalMemberships

    /**
     * Reads the collections and this item's memberships once (a second call keeps what was picked), and whether the
     * item is read-only here. Blocking: call off the main thread.
     */
    fun loadCollections() {
        if (collectionsLoaded) return
        val snap = try { store.load() } catch (e: Exception) { return }
        collectionsLoaded = true
        val current = id?.let { CollectionCatalog.memberships(it, snap).toSet() } ?: emptySet()
        originalMemberships = current
        _collections.value = EditorCollections(
            CollectionCatalog.collections(snap), CollectionsModel.readOnlyCollectionIds(snap), current,
            id != null && CollectionsModel.itemIsReadOnly(id, snap),
        )
    }

    /** The picker's choice (at most 20; view-only collections are neither added nor removed here). */
    fun setPicked(ids: Set<String>) {
        val c = _collections.value
        val kept = ids.filter { it !in c.readOnly }.toSet() + c.picked.filter { it in c.readOnly }
        if (kept.size > CollectionStates.MAX_MEMBERSHIPS) return
        _collections.value = c.copy(picked = kept)
    }

    /** Free plan: an existing 2FA code stays (and can be cleared); adding or changing one needs Pro. */
    val totpNeedsPro: Boolean get() = kind.hasTotp && !isPro()

    /** The form as an unsaved draft (Task 6), stamped [now]. */
    fun draft(now: Long): EditorDraft = _state.value.let { s ->
        EditorDraft(kind, id, original?.let { EditorDraft.recordHash(it) }, s.values, now, s.customFields)
    }

    fun value(key: String): String = _state.value.values[key] ?: ""

    fun set(key: String, v: String) {
        _state.update { s ->
            var n = s.copy(values = s.values + (key to v), error = null)
            if (key == "origin" || key == "url") n = n.copy(needsPunycode = false, websiteError = null)
            if (key == "totp") n = n.copy(totpError = null, totpErrorIsPro = false, totpNeedsUnlock = false, totpUnlockScopes = emptyList())
            if (key == "amount_minor" || key == "currency") n = n.copy(amountError = null)
            n
        }
    }

    // MARK: custom fields (contract 2026-11-18 F4)

    val customFields: List<CustomFieldRow> get() = _state.value.customFields

    /** Another row can be added (at most [CustomFields.MAX_ROWS]). */
    val canAddCustomField: Boolean get() = _state.value.customFields.size < CustomFields.MAX_ROWS

    /** Adds an empty row, hidden by default (as on Windows and Mac); false at the limit. */
    fun addCustomField(): Boolean {
        if (!canAddCustomField) return false
        _state.update { it.copy(customFields = it.customFields + row("", "", true), customFieldsTooMany = false, error = null) }
        return true
    }

    fun removeCustomField(key: Long) = _state.update { s ->
        s.copy(
            customFields = s.customFields.filter { it.key != key }, customFieldErrors = s.customFieldErrors - key,
            customFieldsTooMany = false, error = null,
        )
    }

    /** Changes one row; a too-long name or value is flagged at once, a missing name only on Save. */
    fun setCustomField(key: Long, name: String? = null, value: String? = null, hidden: Boolean? = null) = _state.update { s ->
        var changed: CustomFieldRow? = null
        val rows = s.customFields.map { r ->
            if (r.key != key) r else r.copy(name = name ?: r.name, value = value ?: r.value, hidden = hidden ?: r.hidden).also { changed = it }
        }
        val row = changed ?: return@update s
        val problem = CustomFields.problem(row, requireName = false)
        val errors = if (problem == null) s.customFieldErrors - key else s.customFieldErrors + (key to problem)
        s.copy(customFields = rows, customFieldErrors = errors, error = null)
    }

    /** The upgrade sheet (or its stand-in) was shown. */
    fun dismissUpgrade() = _state.update { it.copy(showUpgrade = false) }

    /**
     * A QR code scanned for the 2FA field: a setup code (otpauth link or Base32 secret) fills the field, anything else
     * leaves it as it was and explains why.
     */
    fun scanTotp(code: String) {
        val text = WebsiteInput.trimmed(code)
        val lower = text.lowercase()
        if (lower.startsWith("otpauth-migration:")) return setTotpError(t.s(R.string.editor_migration_qr))
        try {
            if (Totp.parseField(text) == null) return setTotpError(t.s(R.string.editor_not_totp_qr))
            set("totp", text)
        } catch (e: TotpException) {
            setTotpError(if (lower.startsWith("otpauth")) TotpText.message(e, t) else t.s(R.string.editor_not_totp_qr))
        } catch (e: Exception) {
            setTotpError(t.s(R.string.editor_not_totp_qr))
        }
    }

    fun totpCameraUnavailable() = setTotpError(t.s(R.string.editor_totp_camera))

    private fun setTotpError(message: String) = _state.update { it.copy(totpError = message, totpErrorIsPro = false) }

    // MARK: building the record

    /**
     * The record with [form] applied over the original (unknown fields kept). An empty field the record never had is
     * not added, so opening and saving changes nothing.
     */
    internal fun edited(
        form: Map<String, String> = values,
        rows: List<CustomFieldRow> = customFields,
        keepSealed: Boolean = _state.value.totpSealedKept,
    ): Map<String, JsonValue> {
        val r = LinkedHashMap(original ?: newRecord(kind, clock.now, random))
        val payload = LinkedHashMap((r["payload"] as? JsonValue.Obj)?.fields ?: emptyMap())
        val scope = LinkedHashMap((r["scope"] as? JsonValue.Obj)?.fields ?: emptyMap())
        for (f in kind.fields) {
            val v = form[f.key] ?: ""
            when {
                // Required for web logins; what was typed is reduced to its origin first.
                kind == EditorKind.WEB && f.key == "origin" -> {
                    val new = WebsiteInput.origin(v)
                    val old = (scope["origin"] as? JsonValue.Str)?.v
                    val rows = (scope["urls"] as? JsonValue.Arr)?.items
                    if (old != null && old != new && rows != null) scope["urls"] = movedRows(rows, old, new)
                    scope["origin"] = JsonValue.Str(new)
                }
                kind == EditorKind.WEB && f.key == "totp" -> {
                    val t = totp(v, r["totp"], keepSealed)
                    if (t == null) r.remove("totp") else r["totp"] = t
                }
                // An app login keeps its 2FA setup in the payload, in the same shape.
                kind == EditorKind.APP_LOGIN && f.key == "totp" -> {
                    val t = totp(v, payload["totp"], keepSealed)
                    if (t == null) payload.remove("totp") else payload["totp"] = t
                }
                kind == EditorKind.WEB || f.key == "title" -> if (v.isNotEmpty() || r[f.key] != null) r[f.key] = JsonValue.Str(v)
                f.key == "amount_minor" || f.key == "currency" -> Unit // below, together
                f.control == EditorKind.Control.Toggle ->
                    if (v.isNotEmpty() || payload[f.key] != null) payload[f.key] = JsonValue.Bool(v == "true")
                else -> if (v.isNotEmpty() || payload[f.key] != null) payload[f.key] = JsonValue.Str(v)
            }
        }
        if (kind.isPurchaseLike) {
            // Both or neither (the desktop refuses one alone). A saved amount is never dropped, only zeroed.
            val amount = (form["amount_minor"] ?: "").trim(Amount::isSpace)
            val typed = (form["currency"] ?: "").trim(Amount::isSpace).uppercase()
            if (amount.isEmpty() && payload["amount_minor"] == null) {
                payload.remove("amount_minor")
                payload.remove("currency")
            } else {
                val code = typed.ifEmpty { (payload["currency"] as? JsonValue.Str)?.v ?: "XXX" }
                payload["currency"] = JsonValue.Str(code)
                payload["amount_minor"] = JsonValue.Int(Amount.minorUnits(amount, code))
            }
        }
        // Custom fields: rows left as they were keep the stored list untouched (its own row shape included); changed rows
        // are written as `{name, value, hidden}` (a web login's `custom_fields`, every other kind's `payload.fields`).
        val newFields = CustomFields.json(rows)
        if (!same(newFields, storedFields)) {
            when {
                kind == EditorKind.WEB -> if (newFields.items.isNotEmpty() || r["custom_fields"] != null) r["custom_fields"] = newFields
                newFields.items.isEmpty() -> payload.remove("fields")
                else -> payload["fields"] = newFields
            }
        }
        if (kind == EditorKind.WEB) r["scope"] = JsonValue.Obj(scope) else r["payload"] = JsonValue.Obj(payload)
        // A changed login password keeps the old one in the history (workstream 8: 5 written, 365 days).
        val old = (original?.get("password") as? JsonValue.Str)?.v
        if (kind == EditorKind.WEB && old != null) return PasswordHistory.push(r, old, clock.now)
        return r
    }

    // MARK: actions

    fun save(): SaveResult {
        if (waiting) return fail(SaveResult.NEEDS_PRO) { it.copy(error = t.s(R.string.locked_item_waits), showUpgrade = true) }
        val form = _state.updateAndGetForm()
        val rows = _state.value.customFields
        // Custom fields are checked only when they changed: a stored list is never what blocks a save.
        if (!same(CustomFields.json(rows), storedFields)) {
            val problems = CustomFields.problems(rows)
            val tooMany = CustomFields.tooMany(rows)
            if (problems.isNotEmpty() || tooMany) {
                return fail(SaveResult.INVALID) {
                    it.copy(customFieldErrors = problems, customFieldsTooMany = tooMany, error = t.s(R.string.editor_check_fields))
                }
            }
        }
        var edited: Map<String, JsonValue> = try {
            edited(form, rows)
        } catch (e: AmountException) {
            return fail(SaveResult.INVALID) { it.copy(amountError = e.text(t), error = t.s(R.string.editor_check_amount)) }
        } catch (e: TotpException) {
            return fail(SaveResult.INVALID) { it.copy(totpError = TotpText.message(e, t), error = t.s(R.string.editor_check_totp)) }
        } catch (e: WebsiteInputException) {
            return when (val w = e.error) {
                WebsiteInputError.NeedsPunycode ->
                    fail(SaveResult.NEEDS_PUNYCODE) { it.copy(needsPunycode = true, error = t.s(R.string.editor_punycode)) }
                WebsiteInputError.Required, is WebsiteInputError.Invalid ->
                    fail(SaveResult.INVALID) { it.copy(websiteError = WebsiteInput.message(w, t), error = t.s(R.string.editor_check_website)) }
            }
        } catch (e: Exception) {
            return fail(SaveResult.INVALID) { it.copy(error = t.s(R.string.editor_cannot_save)) }
        }
        // Unchanged: leave the stored bytes alone so the version vector is not bumped.
        val original = original
        var recordUnchanged = false
        if (original != null && same(JsonValue.Obj(edited), JsonValue.Obj(original))) {
            if (!membershipsChanged) return SaveResult.UNCHANGED
            recordUnchanged = true
        }
        if (!recordUnchanged && totpNeedsPro && ProFeatures.totpChangeNeedsPro(totpSetup(edited), original?.let(::totpSetup))) {
            return fail(SaveResult.NEEDS_PRO) {
                it.copy(totpError = ProFeatures.totpMessage(t), totpErrorIsPro = true, error = t.s(R.string.editor_totp_needs_pro), showUpgrade = true)
            }
        }
        // 2FA lock: a new or changed secret is sealed before it is stored (an unchanged one keeps its stored dict).
        if (!recordUnchanged) {
            val newSetup = TotpState.setupOf(edited)
            val oldSetup = original?.let { TotpState.setupOf(it) }
            // Spec section 8: a shared record (a typed item in a shared collection after this save) follows its
            // collection's share lock, applied after the save ([TotpLockVault.regovern]); web logins are personal.
            val shared = kind.ns == Namespace.ITEM && kind.raw != "document" && try {
                val snap = store.load()
                val ids = CollectionsModel.sharedCollectionIds(snap)
                // The picker's choice once loaded, else the stored memberships (the save keeps them).
                val picked = if (collectionsLoaded) _collections.value.picked else id?.let { CollectionCatalog.memberships(it, snap) }.orEmpty()
                ids.isNotEmpty() && picked.any { it in ids }
            } catch (e: Exception) {
                false
            }
            if (newSetup != null && newSetup != oldSetup && !shared) {
                edited = try {
                    TotpLock.withTotp(edited, sealTotp(newSetup, oldSetup))
                } catch (e: TotpLockVaultException) {
                    return fail(SaveResult.INVALID) {
                        val text = t.s(R.string.editor_totp_needs_unlock)
                        it.copy(totpError = text, totpNeedsUnlock = true, error = text, totpUnlockScopes = e.needs)
                    }
                }
            }
        }
        return try {
            val snap = store.load()
            // A view-only shared item never changes here, whatever the editor shows (sub-plan 07).
            if (id != null && CollectionsModel.itemIsReadOnly(id, snap)) return refuseReadOnly()
            // The stored item must still be the one this editor opened (or last saved): a sync that changed or deleted it
            // meanwhile is never overwritten (nor a deleted item brought back) by this form.
            if (id != null && original != null) {
                val stored = ((snap.records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields
                if (stored == null || snap.meta[id]?.deleted == true) {
                    return fail(SaveResult.FAILED) { it.copy(error = t.s(R.string.editor_already_removed)) }
                }
                if (stored != expected) {
                    return fail(SaveResult.FAILED) { it.copy(error = t.s(R.string.editor_item_changed), staleEdits = true) }
                }
            }
            if (isNew && !ItemLimit.allows(ItemLimit.Action.CREATE, snap, isPro())) {
                return fail(SaveResult.NEEDS_PRO) { it.copy(showUpgrade = true) }
            }
            if (!recordUnchanged && original != null) {
                val before = normalOrNull(JsonValue.Obj(original))
                val after = normalOrNull(JsonValue.Obj(edited))
                if (before != null && after != null && same(withoutStamp(before), withoutStamp(after))) {
                    if (!membershipsChanged) return SaveResult.UNCHANGED
                    recordUnchanged = true
                }
            }
            var records: Map<String, JsonValue> = LinkedHashMap(snap.records)
            val rid: String
            if (recordUnchanged && id != null) {
                rid = id
            } else {
                val stamped = LinkedHashMap(edited)
                val now = clock.now
                stamped["updated_at"] = JsonValue.Int(now)
                val created = stamped["created_at"]
                if (created is JsonValue.Int && created.v > now) stamped["created_at"] = JsonValue.Int(now)
                val record = Normalise.normalForm(kind.ns, JsonValue.Obj(stamped))
                rid = ((record as? JsonValue.Obj)?.fields?.get("id") as? JsonValue.Str)?.v
                    ?: return fail(SaveResult.INVALID) { it.copy(error = t.s(R.string.editor_cannot_save)) }
                if (id != null && rid != id) return fail(SaveResult.INVALID) { it.copy(error = t.s(R.string.editor_cannot_save)) }
                if (isNew && snap.records[rid] != null) return fail(SaveResult.FAILED) { it.copy(error = t.s(R.string.editor_cannot_save)) }
                records = LinkedHashMap(records).apply { put(rid, Wrapper.make(kind.ns, record)) }
            }
            if (membershipsChanged) {
                val moved = CollectionCatalog.setMemberships(
                    rid, kind.raw, _collections.value.picked.toList(), snap.copy(records = records),
                    CollectionsModel.readOnlyCollectionIds(snap),
                )
                if (moved != null) records = moved.records
            }
            // Section 8: the saved item's 2FA secret follows the lock that governs it now (a share lock, the personal
            // lock, or none); needs the keys unlocked: LOCKED otherwise.
            if (membershipsChanged || !recordUnchanged) {
                records = try {
                    val change = StoreChange(snap.revision, records, snap.meta, snap.sync)
                    (TotpLockVault.current?.regovern(change, snap, listOf(rid), clock.now)
                        ?: TotpLockVault.regovern(change, snap, listOf(rid), clock.now)).records
                } catch (e: TotpLockVaultException) {
                    if (e.kind == TotpLockVaultException.Kind.SHARE_MULTI) {
                        return fail(SaveResult.INVALID) {
                            val text = t.s(R.string.totp_lock_share_multi)
                            it.copy(totpError = text, error = text)
                        }
                    }
                    return fail(SaveResult.INVALID) {
                        val text = t.s(R.string.totp_lock_move_needs_unlock)
                        it.copy(totpError = text, totpNeedsUnlock = true, error = text, totpUnlockScopes = e.needs)
                    }
                }
            }
            store.commit(StoreChange(snap.revision, records, snap.meta, snap.sync))
            originalMemberships = _collections.value.picked
            expected = ((records[rid] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields
            SaveResult.SAVED
        } catch (e: CollectionCatalogException) {
            fail(SaveResult.INVALID) { it.copy(error = CollectionsModel.text(e, t)) }
        } catch (e: ReadOnlyCollectionException) {
            fail(SaveResult.INVALID) { it.copy(error = t.s(R.string.collections_read_only)) }
        } catch (e: NormaliseException) {
            when (e.kind) {
                NormaliseException.Kind.NEEDS_PUNYCODE ->
                    fail(SaveResult.NEEDS_PUNYCODE) { it.copy(needsPunycode = true, error = t.s(R.string.editor_punycode)) }
                NormaliseException.Kind.REJECTED -> fail(SaveResult.INVALID) { it.copy(error = kind.friendlyError(e.detail, t)) }
                NormaliseException.Kind.NOT_PHONE_KIND -> fail(SaveResult.FAILED) { it.copy(error = t.s(R.string.editor_save_failed)) }
            }
        } catch (e: Exception) {
            fail(SaveResult.FAILED) { it.copy(error = t.s(R.string.editor_save_failed)) }
        }
    }

    /** Clears every message and returns the form as it is now (one consistent read for the whole save). */
    private fun MutableStateFlow<EditorState>.updateAndGetForm(): Map<String, String> {
        update {
            it.copy(
                error = null, needsPunycode = false, totpError = null, websiteError = null, amountError = null,
                totpNeedsUnlock = false, totpUnlockScopes = emptyList(), customFieldErrors = emptyMap(), customFieldsTooMany = false,
                staleEdits = false, notice = null,
            )
        }
        return value.values
    }

    /**
     * "Keep my edits" after a save was refused because the stored item changed since this editor opened it (a sync,
     * another screen). The edits go on top of the stored version: a field changed here keeps what was typed, a field
     * left alone takes the stored value, the custom fields keep the rows typed here when they were changed, and a 2FA
     * secret left alone follows the stored one. Nothing is written: the person checks the form and saves again, and that
     * save is checked against the version read here. False, with nothing changed, when the item is gone or cannot be
     * read. Blocking: call off the main thread.
     */
    fun keepMyEdits(): Boolean {
        val id = id ?: return false
        if (waiting) return false
        val snap = try { store.load() } catch (e: Exception) { return false }
        if (snap.meta[id]?.deleted == true) return false
        val stored = ((snap.records[id] as? JsonValue.Obj)?.fields?.get("record") as? JsonValue.Obj)?.fields ?: return false
        val web = kind == EditorKind.WEB
        val newBase = values(stored, kind)
        val newFields = CustomFields.stored(stored, web)
        val wasSealed = originalSealed
        val nowSealed = TotpState.setupOf(stored)?.let { TotpLock.isSealed(it) } == true
        _state.update { s ->
            val merged = LinkedHashMap(newBase)
            for (f in kind.fields) {
                val typed = s.values[f.key] ?: ""
                if (typed != (baseValues[f.key] ?: "")) merged[f.key] = typed
            }
            val totpTouched = kind.hasTotp && ((s.values["totp"] ?: "") != (baseValues["totp"] ?: "") || s.totpSealedKept != wasSealed)
            val rowsTouched = s.customFields.map { Triple(it.name, it.value, it.hidden) } != baseFields
            s.copy(
                values = merged,
                customFields = if (rowsTouched) s.customFields else newFields.map { (n, v, h) -> row(n, v, h) },
                totpSealedKept = if (totpTouched) s.totpSealedKept && nowSealed else nowSealed,
                error = null, staleEdits = false, notice = t.s(R.string.editor_edits_kept),
                totpError = null, totpNeedsUnlock = false, totpUnlockScopes = emptyList(),
            )
        }
        original = stored
        expected = stored
        baseValues = newBase
        baseFields = newFields
        storedFields = CustomFields.json(newFields.map { (n, v, h) -> CustomFieldRow(0, n, v, h) })
        return true
    }

    private inline fun fail(result: SaveResult, change: (EditorState) -> EditorState): SaveResult {
        _state.update(change)
        return result
    }

    /**
     * Removes the record and writes its tombstone the way `SyncMeta.localView` would (one bump for this device), so
     * the next sync publishes the delete. With no sync state (meta kept after Leave) there is no device to bump with;
     * the meta is left for `SyncMeta.localView`, which tombstones a meta whose record is gone with exactly one bump on
     * the next join. Writing an unbumped tomb here would lose the delete.
     *
     * With [move] (Recently deleted, `PhoneTrash.mover`) the item is kept on this phone first; the trash then writes the
     * same tombstone.
     */
    fun delete(move: ((String) -> SaveResult)? = null): SaveResult {
        val id = id ?: return SaveResult.FAILED
        val snap = try { store.load() } catch (e: Exception) { null }
        if (snap != null && CollectionsModel.itemIsReadOnly(id, snap)) return refuseReadOnly()
        val r = move?.invoke(id) ?: delete(id, store, clock)
        if (r == SaveResult.INVALID) return refuseReadOnly()
        _state.update {
            it.copy(
                error = if (r == SaveResult.FAILED) t.s(R.string.editor_delete_failed) else it.error,
                alreadyRemoved = r == SaveResult.UNCHANGED,
            )
        }
        return r
    }

    fun clearAlreadyRemoved() = _state.update { it.copy(alreadyRemoved = false) }

    /** A view-only shared item: nothing is written and the editor says why. */
    private fun refuseReadOnly(): SaveResult {
        _collections.update { it.copy(isReadOnly = true) }
        return fail(SaveResult.INVALID) { it.copy(error = t.s(R.string.collections_read_only_item)) }
    }

    private fun normalOrNull(r: JsonValue): JsonValue? = try {
        Normalise.normalForm(kind.ns, r)
    } catch (_: Exception) {
        null
    }

    /** Never shows the form's values or the record. */
    override fun toString(): String = "EditorModel(kind=$kind, isNew=$isNew, state=${_state.value})"

    companion object {
        /**
         * A changed Website moves the login: the URL rows on the old site (its exact-origin row and any imported page
         * address there) give way to the new exact origin as `urls[0]`, which the desktop treats as authoritative
         * (`migrate_web_scope`); rows on other sites stay. Port of iPhone `EditorModel.movedRows`.
         */
        internal fun movedRows(rows: List<JsonValue>, old: String, new: String): JsonValue {
            val first = JsonValue.Obj(linkedMapOf("url" to JsonValue.Str(new), "match" to JsonValue.Str("exact_origin")))
            val kept = rows.filter { row ->
                val obj = (row as? JsonValue.Obj)?.fields
                val url = (obj?.get("url") as? JsonValue.Str)?.v ?: (row as? JsonValue.Str)?.v ?: return@filter false
                val origin = try { Origin.originOf(url) } catch (e: Exception) { return@filter true }
                val match = (obj?.get("match") as? JsonValue.Str)?.v ?: "exact_origin"
                origin != old && !(origin == new && match == "exact_origin")
            }
            return JsonValue.Arr(listOf(first) + kept)
        }

        /** The record's stored 2FA setup, wherever its kind keeps it (null when none). */
        private fun totpSetup(r: Map<String, JsonValue>): JsonValue? =
            app.localgatekeys.android.vault.TotpState.setupOf(r)?.let { JsonValue.Obj(it) }

        /** The form's values for a stored record. */
        fun values(r: Map<String, JsonValue>, kind: EditorKind): Map<String, String> {
            val out = LinkedHashMap<String, String>()
            val payload = (r["payload"] as? JsonValue.Obj)?.fields ?: emptyMap()
            for (f in kind.fields) {
                val v: String? = when {
                    kind == EditorKind.WEB && f.key == "origin" -> ((r["scope"] as? JsonValue.Obj)?.fields?.get("origin") as? JsonValue.Str)?.v
                    kind == EditorKind.WEB && f.key == "totp" -> ((r["totp"] as? JsonValue.Obj)?.fields?.get("secret") as? JsonValue.Str)?.v
                    kind == EditorKind.APP_LOGIN && f.key == "totp" -> ((payload["totp"] as? JsonValue.Obj)?.fields?.get("secret") as? JsonValue.Str)?.v
                    kind == EditorKind.WEB || f.key == "title" -> (r[f.key] as? JsonValue.Str)?.v
                    else -> when (val p = payload[f.key]) {
                        is JsonValue.Bool -> if (p.v) "true" else "false"
                        is JsonValue.Str -> p.v
                        else -> null
                    }
                }
                if (v != null) out[f.key] = v
            }
            if (kind.isPurchaseLike) {
                // The desktop's empty amount is 0 in "XXX" (no currency): shown as blank fields.
                val code = (payload["currency"] as? JsonValue.Str)?.v ?: ""
                val minor = (payload["amount_minor"] as? JsonValue.Int)?.v ?: 0L
                out["currency"] = if (code == "XXX") "" else code
                out["amount_minor"] = if (minor == 0L && (code == "XXX" || code.isEmpty())) "" else Amount.text(minor, code)
            }
            return out
        }

        /**
         * The `totp` value for the 2FA field, in the desktop editor's `config()` shape: {secret, algorithm, digits,
         * period}; a bare secret keeps the stored algorithm/digits/period. An empty field removes it (null); a field
         * showing the stored secret leaves the stored value as it was.
         */
        fun totp(text: String, current: JsonValue?, keepSealed: Boolean = false): JsonValue? {
            val existing = (current as? JsonValue.Obj)?.fields
            if (WebsiteInput.trimmed(text).isEmpty()) {
                // A sealed secret is kept unless removed ("2FA set up (locked)"); it is never shown in the field.
                if (keepSealed && TotpLock.isSealed(existing)) return current
                return if (existing == null) current else null
            }
            if (existing != null && (existing["secret"] as? JsonValue.Str)?.v == text) return current
            var defaults = TotpConfig("")
            if (existing != null) {
                (existing["algorithm"] as? JsonValue.Str)?.let { defaults = defaults.copy(algorithm = it.v) }
                (existing["digits"] as? JsonValue.Int)?.let { defaults = defaults.copy(digits = it.v.toInt()) }
                (existing["period"] as? JsonValue.Int)?.let { defaults = defaults.copy(period = it.v.toInt()) }
            }
            val c = Totp.parseField(text, defaults) ?: return null
            return JsonValue.Obj(
                mapOf(
                    "secret" to JsonValue.Str(c.secret), "algorithm" to JsonValue.Str(c.algorithm),
                    "digits" to JsonValue.Int(c.digits.toLong()), "period" to JsonValue.Int(c.period.toLong()),
                ),
            )
        }

        /** An empty record of [kind]. */
        fun newRecord(kind: EditorKind, now: Long, random: RandomSource): Map<String, JsonValue> {
            val n = JsonValue.Int(now)
            val r = linkedMapOf(
                "id" to JsonValue.Str(uuid4(random)), "kind" to JsonValue.Str(kind.raw),
                "created_at" to n, "updated_at" to n, "favorite" to JsonValue.Bool(false), "tags" to JsonValue.Arr(emptyList()),
            )
            if (kind == EditorKind.WEB) {
                r["label"] = JsonValue.Str("")
                r["username"] = JsonValue.Str("")
                r["password"] = JsonValue.Str("")
                r["scope"] = JsonValue.Obj(emptyMap())
            } else {
                r["title"] = JsonValue.Str("")
                r["payload"] = JsonValue.Obj(emptyMap())
            }
            return r
        }

        /** Python `str(uuid.uuid4())`. */
        fun uuid4(random: RandomSource): String {
            val b = random.bytes(16)
            b[6] = ((b[6].toInt() and 0x0F) or 0x40).toByte()
            b[8] = ((b[8].toInt() and 0x3F) or 0x80).toByte()
            val h = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
            return listOf(0 until 8, 8 until 12, 12 until 16, 16 until 20, 20 until 32).joinToString("-") { h.substring(it) }
        }

        /** Byte comparison of canonical forms. */
        fun same(a: JsonValue, b: JsonValue): Boolean = try {
            CanonicalJson.encode(a, Dialect.UTF8).contentEquals(CanonicalJson.encode(b, Dialect.UTF8))
        } catch (_: Exception) {
            false
        }

        private fun withoutStamp(r: JsonValue): JsonValue = (r as? JsonValue.Obj)?.let { JsonValue.Obj(it.fields - "updated_at") } ?: r

        /**
         * [EditorModel.delete] for any item id (the passkey screen and delete-only kinds share it). A collection state is
         * never deleted here (UNCHANGED), and an item in a view-only shared collection is refused (INVALID); the item's
         * membership goes with it (a Recently deleted row keeps it: `CollectionCatalog.trashRecord`).
         */
        fun delete(id: String, store: ItemStore, clock: UnixClock): SaveResult = try {
            val snap = store.load()
            if (CollectionStates.isStateId(id) || IconStates.isStateId(id) || id !in snap.records) {
                SaveResult.UNCHANGED
            } else if (CollectionsModel.itemIsReadOnly(id, snap)) {
                SaveResult.INVALID
            } else {
                val records = LinkedHashMap(CollectionCatalog.withoutMembership(id, snap.records)).apply { remove(id) }
                val meta = LinkedHashMap(snap.meta)
                val m = meta[id]
                val device = snap.sync?.deviceId
                if (m != null && !m.deleted && device != null) {
                    meta[id] = SyncMeta.tomb(VersionVector.bump(m.vv, device), clock.now)
                }
                store.commit(StoreChange(snap.revision, records, meta, snap.sync))
                SaveResult.SAVED
            }
        } catch (_: Exception) {
            SaveResult.FAILED
        }

        /**
         * [delete] for each of [ids] (same rules per item) in ONE store commit (`StoreBatch`): how many were deleted,
         * 0 when that commit failed (nothing was written then).
         */
        fun deleteAll(ids: List<String>, store: ItemStore, clock: UnixClock): Int =
            app.localgatekeys.android.vault.StoreBatch.run(store) { batch -> ids.count { delete(it, batch, clock) == SaveResult.SAVED } } ?: 0
    }
}

/** The editor screen's copy (the iPhone's, with "phone" for "iPhone"). */
object EditorScreenText {
    fun title(kind: EditorKind, isNew: Boolean, t: Txt): String = t.s(if (isNew) kind.newTitle else kind.editTitle)

    @StringRes val DELETE_ITEM = R.string.editor_delete_item
    @StringRes val DELETE_TITLE = R.string.editor_delete_title
    @StringRes val DELETE_MESSAGE = R.string.editor_delete_message

    /** The detail screen's Delete, for kinds the phone cannot edit. */
    @StringRes val DELETE_ONLY_MESSAGE = R.string.editor_delete_only_message

    /**
     * The delete confirmation's text (audit H2). With [retentionDays] (this phone has Recently deleted) the item can be
     * restored for that many days, the period set in Recently deleted; without it the delete is final. [onlyOnPc]: a
     * kind the phone cannot edit (the detail screen's Delete).
     */
    fun deleteMessage(t: Txt, retentionDays: Int?, onlyOnPc: Boolean = false): String = when {
        retentionDays == null -> t.s(if (onlyOnPc) DELETE_ONLY_MESSAGE else DELETE_MESSAGE)
        onlyOnPc -> t.plural(R.plurals.editor_delete_trash_only_message, retentionDays, retentionDays)
        else -> t.plural(R.plurals.editor_delete_trash_message, retentionDays, retentionDays)
    }

    /** The confirm button: "Delete" when the item goes to Recently deleted, "Delete forever" when nothing keeps it. */
    fun deleteButton(t: Txt, retentionDays: Int?): String =
        t.s(if (retentionDays == null) R.string.trash_delete_forever else R.string.common_delete)
    @StringRes val DELETE_FAILED = R.string.editor_delete_failed
    @StringRes val URL_PUNYCODE = R.string.editor_url_punycode
    @StringRes val ORIGIN_PUNYCODE = R.string.editor_origin_punycode
    @StringRes val SECRET_EMPTY = R.string.editor_secret_empty
    @StringRes val ALREADY_REMOVED = R.string.editor_already_removed

    /** A hidden multi-line secret: "•••••••• (3 lines)". */
    fun hiddenLines(text: String, t: Txt): String {
        val lines = text.split('\n', '\r').count { it.isNotEmpty() }
        return t.plural(R.plurals.editor_hidden_lines, lines, lines)
    }
}

/** The editor's date fields: ISO `yyyy-MM-dd` in UTC, as the desktop stores them. */
object IsoDate {
    private val format: java.time.format.DateTimeFormatter =
        java.time.format.DateTimeFormatter.ofPattern("uuuu-MM-dd", java.util.Locale.ROOT)
            .withResolverStyle(java.time.format.ResolverStyle.STRICT)

    /** The day [text] names when it is exactly a valid `yyyy-MM-dd`; null for anything else (an ISO week date, say). */
    fun parse(text: String): java.time.LocalDate? = try {
        java.time.LocalDate.parse(text, format).takeIf { it.format(format) == text }
    } catch (_: Exception) {
        null
    }

    fun format(day: java.time.LocalDate): String = day.format(format)

    /** Today in UTC ("Add"). */
    fun today(clock: UnixClock): String = format(java.time.LocalDate.ofEpochDay(Math.floorDiv(clock.now, 86_400L)))

    /** UTC midnight in milliseconds (the date picker's unit). */
    fun utcMillis(day: java.time.LocalDate): Long = day.toEpochDay() * 86_400_000L

    fun fromUtcMillis(millis: Long): String = format(java.time.LocalDate.ofEpochDay(Math.floorDiv(millis, 86_400_000L)))
}
