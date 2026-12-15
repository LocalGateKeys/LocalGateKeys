package app.localgatekeys.android.autofill

import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.Txt
import androidx.annotation.StringRes
import app.localgatekeys.android.editor.EditorModel
import app.localgatekeys.android.editor.WebsiteInput
import app.localgatekeys.android.pro.ItemLimit
import app.localgatekeys.android.pro.WaitingItems
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Casefold
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.records.Normalise
import app.localgatekeys.core.records.PasswordHistory
import app.localgatekeys.core.records.PyStrip
import app.localgatekeys.core.records.UrlMatcher
import app.localgatekeys.core.records.Wrapper
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.itemRecords

/** What the save sheet offers for a login the person just typed. */
sealed interface SaveDecision {
    data object New : SaveDecision

    /** The free plan is full and there is no Pro: Save is refused with the limit message. */
    data object NeedsPro : SaveDecision

    data class Update(val itemId: String) : SaveDecision

    data class Unchanged(val itemId: String) : SaveDecision

    companion object {
        /** Shown when the free plan is full. */
        fun limitMessage(t: Txt): String = t.plural(R.plurals.autofill_limit_message, ItemLimit.FREE_ITEMS, ItemLimit.FREE_ITEMS)

        private fun text(v: JsonValue?): String = (v as? JsonValue.Str)?.v ?: ""

        private fun sameUser(a: String, b: String): Boolean = Casefold.fold(PyStrip.strip(a)) == Casefold.fold(PyStrip.strip(b))

        private fun live(s: StoreSnapshot, appLogins: Boolean = false): List<Pair<String, Map<String, JsonValue>>> = s.itemRecords.entries.mapNotNull { (id, w) ->
            if (s.meta[id]?.deleted == true) return@mapNotNull null
            val f = (w as? JsonValue.Obj)?.fields ?: return@mapNotNull null
            val r = (f["record"] as? JsonValue.Obj)?.fields ?: return@mapNotNull null
            when {
                f["ns"] == JsonValue.Str(Namespace.ENTRY.wire) && r["kind"] == JsonValue.Str("web") -> id to r
                appLogins && f["ns"] == JsonValue.Str(Namespace.ITEM.wire) && r["kind"] == JsonValue.Str("app_login") -> id to r
                else -> null
            }
        }

        private fun payload(r: Map<String, JsonValue>): Map<String, JsonValue> = (r["payload"] as? JsonValue.Obj)?.fields ?: emptyMap()

        private fun isAppLogin(r: Map<String, JsonValue>): Boolean = r["kind"] == JsonValue.Str("app_login")

        /** (username, password) a fill writes: top level for a web login, the payload for an app login. */
        fun credentials(r: Map<String, JsonValue>): Pair<String, String> =
            if (isAppLogin(r)) text(payload(r)["username"]) to text(payload(r)["password"]) else text(r["username"]) to text(r["password"])

        /** The row title of a fillable record. */
        fun titleOf(r: Map<String, JsonValue>): String = text(if (isAppLogin(r)) r["title"] else r["label"]).ifEmpty { credentials(r).first }

        /**
         * Existing login for [target] and [username] (web: URL match; app: the local pairings), then the limit. Logins
         * in [hidden] (travel mode, contract section 2.3) count as absent: the sheet neither reveals nor updates them.
         * So do logins [waiting] for Pro (contract 2026-12-01 L4): never a match, never overwritten; the save is a new
         * login under the normal limit.
         */
        fun decide(
            s: StoreSnapshot,
            target: FillTarget,
            username: String,
            password: String,
            isPro: Boolean,
            matcher: FillMatcher,
            index: FillIndex,
            hidden: Set<String> = emptySet(),
            waiting: (String) -> Boolean = WaitingItems::isWaiting,
        ): SaveDecision {
            val existing = live(s, appLogins = target is FillTarget.App).filter { (id, r) ->
                id !in hidden && !waiting(id) && matcher.recordMatches(r, id, target, index) && sameUser(credentials(r).first, username)
            }
                .sortedByDescending { (_, r) -> (r["updated_at"] as? JsonValue.Int)?.v ?: 0L }
                .firstOrNull()
            if (existing != null) {
                val (id, r) = existing
                return if (credentials(r).second == password) Unchanged(id) else Update(id)
            }
            return if (ItemLimit.allows(ItemLimit.Action.CREATE, s, isPro)) New else NeedsPro
        }

        /** The title a new login gets: the site's host without `www.`. */
        fun titleFor(origin: String): String = try {
            UrlMatcher.hostOf(origin).removePrefix("www.")
        } catch (e: Exception) {
            origin
        }

        /** A new web login in normal form (throws `NormaliseException` / `OriginException` for a bad website). */
        fun newRecord(website: String, username: String, password: String, now: Long, random: RandomSource): JsonValue {
            // The item editor's rules: a bare "shop.example.com" gets https://, as the user expects.
            val origin = WebsiteInput.origin(website)
            val r = LinkedHashMap(EditorModel.newRecord(app.localgatekeys.android.editor.EditorKind.WEB, now, random))
            r["label"] = JsonValue.Str(titleFor(origin))
            r["username"] = JsonValue.Str(username)
            r["password"] = JsonValue.Str(password)
            r["scope"] = JsonValue.Obj(mapOf("origin" to JsonValue.Str(origin)))
            return Normalise.normalForm(Namespace.ENTRY, JsonValue.Obj(r))
        }

        /**
         * A new app login (`app_login`) for an app with no website: titled [appName], offered to [packageName] only.
         */
        fun newAppRecord(packageName: String, appName: String, username: String, password: String, now: Long, random: RandomSource): JsonValue {
            val r = LinkedHashMap(EditorModel.newRecord(app.localgatekeys.android.editor.EditorKind.APP_LOGIN, now, random))
            r["title"] = JsonValue.Str(appName.ifBlank { packageName })
            r["payload"] = JsonValue.Obj(
                linkedMapOf(
                    "app" to JsonValue.Str(appName), "username" to JsonValue.Str(username), "password" to JsonValue.Str(password),
                    "android_package" to JsonValue.Str(packageName),
                ),
            )
            return Normalise.normalForm(Namespace.ITEM, JsonValue.Obj(r))
        }

        /** [record] with [password] and the old one in its history (an app login: the payload password is replaced). */
        fun updatedRecord(record: Map<String, JsonValue>, password: String, now: Long): JsonValue {
            if (isAppLogin(record)) {
                val r = LinkedHashMap(record)
                r["payload"] = JsonValue.Obj(LinkedHashMap(payload(record)).apply { put("password", JsonValue.Str(password)) })
                r["updated_at"] = JsonValue.Int(now)
                return Normalise.normalForm(Namespace.ITEM, JsonValue.Obj(r))
            }
            val old = text(record["password"])
            val r = LinkedHashMap(record)
            r["password"] = JsonValue.Str(password)
            r["updated_at"] = JsonValue.Int(now)
            return Normalise.normalForm(Namespace.ENTRY, JsonValue.Obj(PasswordHistory.push(r, old, now)))
        }

        /** The change that writes [record] (normal form) over [s]. */
        fun change(s: StoreSnapshot, record: JsonValue): StoreChange {
            val id = ((record as JsonValue.Obj).fields["id"] as JsonValue.Str).v
            val records = LinkedHashMap(s.records)
            val ns = if (isAppLogin(record.fields)) Namespace.ITEM else Namespace.ENTRY
            records[id] = Wrapper.make(ns, record)
            return StoreChange(s.revision, records, s.meta, s.sync)
        }

        fun recordOf(s: StoreSnapshot, id: String): Map<String, JsonValue>? = live(s).firstOrNull { it.first == id }?.second

        /** A web login or an app login: what the fill sheet and the save sheet's update may use. */
        fun fillRecordOf(s: StoreSnapshot, id: String): Map<String, JsonValue>? = live(s, appLogins = true).firstOrNull { it.first == id }?.second
    }
}
