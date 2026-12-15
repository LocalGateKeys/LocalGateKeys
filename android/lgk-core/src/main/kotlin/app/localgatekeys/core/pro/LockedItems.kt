package app.localgatekeys.core.pro

import app.localgatekeys.core.json.JsonValue

/**
 * Items waiting for Pro: the pure rules (contract 2026-12-01 "free-import-locked-items", L1 and L2), a port of the
 * desktop's `locked_items.py` and LGKCore's `LockedItems.swift`, checked against `tests/vectors/locked_items/gate.json`.
 *
 * On the free plan, items that arrive through an import or a phone-backup restore while no free place is left are stored
 * like every other item but wait for Pro ("locked" in code). Which items wait is recorded ONLY in a device-local,
 * encrypted list `{"schema": 1, "ids": [...]}` (Android: the never-synced local data, key `locked_items`); it is never
 * derived from a count, so an item the user already uses can never become waiting (invariant I1).
 *
 * Protection level: the list lives inside the user's own encrypted store, so it cannot be edited without the master
 * password; but anyone who can decrypt their own vault, or who runs an older build, gets every item usable, and export of
 * waiting items is allowed by design. The gate protects convenience (fill, copy, sync, codes), not secrecy. For that
 * reason every malformed list reads as EMPTY (fail open): that gives what an older build gives and never takes a usable
 * item away.
 *
 * Terms, for one vault on this device: `live` = the ids `ItemLimit.liveCount` counts; `locked` = the parsed list (only
 * its intersection with `live` counts); `offset` = the desktop's count of items in other vaults (0 on phones);
 * `usable = |live minus locked| + offset`. No I/O here.
 */
object LockedItems {
    /** The free plan's item limit: the one constant (`ItemLimit.FREE_ITEMS` is this value). */
    const val FREE_LIMIT = 7
    /** The only list schema this build reads; any other value reads as the empty list. */
    const val SCHEMA = 1L
    /** Longest id, in Unicode code points (not UTF-16 units, not grapheme clusters). */
    const val MAX_ID_LENGTH = 128
    /** Most entries a list may hold (the desktop allows 20,000 logins plus 20,000 typed items). */
    const val MAX_IDS = 40_000

    /** Where one import or restore row goes. */
    enum class Placement { USABLE, LOCKED }

    /** True for a string of 1..[MAX_ID_LENGTH] code points. Ids are opaque: no trimming, no case folding. */
    fun validId(id: String): Boolean = id.isNotEmpty() && id.codePointCount(0, id.length) <= MAX_ID_LENGTH

    /**
     * The waiting ids in [raw] (the stored JSON value; null = missing), duplicates collapsed, first occurrence kept.
     * Exactly `{"schema": 1, "ids": [...]}` is accepted: those two keys and no others, `schema` the JSON integer 1,
     * `ids` an array of at most [MAX_IDS] entries (counted before duplicates collapse), each a valid id. Anything else
     * reads as the empty list (fail open). Never throws.
     */
    fun parse(raw: JsonValue?): List<String> {
        val o = (raw as? JsonValue.Obj)?.fields ?: return emptyList()
        if (o.keys != setOf("schema", "ids")) return emptyList()
        if ((o["schema"] as? JsonValue.Int)?.v != SCHEMA) return emptyList()
        val items = (o["ids"] as? JsonValue.Arr)?.items ?: return emptyList()
        if (items.size > MAX_IDS) return emptyList()
        val out = LinkedHashSet<String>()
        for (v in items) {
            val id = (v as? JsonValue.Str)?.v ?: return emptyList()
            if (!validId(id)) return emptyList()
            out.add(id)
        }
        return out.toList()
    }

    /**
     * The value to store for [ids]: `{"schema": 1, "ids": [...]}`, duplicates collapsed, order kept. Throws
     * [IllegalArgumentException] for an invalid id or more than [MAX_IDS] distinct ids: a writer never stores a list that
     * [parse] would read as empty without meaning to.
     */
    fun json(ids: Collection<String>): JsonValue {
        val unique = LinkedHashSet(ids)
        for (id in unique) require(validId(id)) { "a waiting-item id must be a string of 1 to 128 characters" }
        require(unique.size <= MAX_IDS) { "too many waiting items for one list" }
        return JsonValue.Obj(linkedMapOf("schema" to JsonValue.Int(SCHEMA), "ids" to JsonValue.Arr(unique.map { JsonValue.Str(it) })))
    }

    /** The list after an import or restore wrote [newIds] as waiting (I1: the only way ids join the list). */
    fun addArrivals(locked: List<String>, newIds: Collection<String>): List<String> = LinkedHashSet(locked + newIds).toList()

    /** The list without [ids] (import undo, "Use this item"). Order kept. */
    fun removeIds(locked: List<String>, ids: Collection<String>): List<String> {
        val gone = ids.toHashSet()
        return LinkedHashSet(locked).filter { it !in gone }
    }

    /** The list without ids that are neither live nor in Recently deleted ([known] = live ids plus trash ids). */
    fun prune(locked: List<String>, known: Collection<String>): List<String> {
        val keep = known as? Set<String> ?: known.toHashSet()
        return LinkedHashSet(locked).filter { it in keep }
    }

    /** L3: the first time Pro is seen the list is deleted for good; without Pro it is returned unchanged (deduplicated). */
    fun clearOnPro(locked: List<String>, isPro: Boolean): List<String> = if (isPro) emptyList() else LinkedHashSet(locked).toList()

    private fun count(name: String, value: Int): Int {
        require(value >= 0) { "$name must be a non-negative integer" }
        return value
    }

    /** `|live minus locked| + offset`: the items that use free places. Waiting items never count toward the limit. */
    fun usableCount(live: Collection<String>, locked: Collection<String>, offset: Int = 0): Int {
        val waiting = locked as? Set<String> ?: locked.toHashSet()
        return live.count { it !in waiting } + count("offset", offset)
    }

    /** Rule 1: may this item's secrets be shown, copied, filled or edited? `isPro || id not in locked`. */
    fun mayUse(id: String, locked: Collection<String>, isPro: Boolean): Boolean = isPro || id !in locked

    /** Rule 2: may [n] new usable items be created? `isPro || usable + n <= FREE_LIMIT`. */
    fun mayAdd(n: Int, live: Collection<String>, locked: Collection<String>, isPro: Boolean, offset: Int = 0): Boolean {
        count("n", n)
        if (isPro) {
            count("offset", offset)
            return true
        }
        return usableCount(live, locked, offset) + n <= FREE_LIMIT
    }

    /** Rule 3: may this waiting item take a free place ("Use this item")? Never on Pro (everything is usable there). */
    fun mayUnlockIntoFreePlace(id: String, live: Collection<String>, locked: Collection<String>, isPro: Boolean, offset: Int = 0): Boolean {
        if (isPro) {
            count("offset", offset)
            return false
        }
        return id in locked && id in live && usableCount(live, locked, offset) < FREE_LIMIT
    }

    /** "Use this item": the list without [id], or null when rule 3 refuses (list unchanged). */
    fun unlockIntoFreePlace(id: String, live: Collection<String>, locked: List<String>, isPro: Boolean, offset: Int = 0): List<String>? =
        if (mayUnlockIntoFreePlace(id, live, locked, isPro, offset)) removeIds(locked, listOf(id)) else null

    /** May this item come back from Recently deleted? A waiting item always may (it comes back waiting); else `mayAdd(1)`. */
    fun mayRestore(id: String, live: Collection<String>, locked: Collection<String>, isPro: Boolean, offset: Int = 0): Boolean {
        if (id in locked) {
            count("offset", offset)
            return true
        }
        return mayAdd(1, live, locked, isPro, offset)
    }

    /**
     * Rule 4: which import / restore rows become usable and which arrive waiting, in row order. `remaining` starts at
     * infinity on Pro, else `max(0, FREE_LIMIT - usable)`; a row whose cost fits is usable and takes its cost, otherwise
     * the WHOLE row is locked (a card and its extra-details note wait together). Greedy. A cost-0 row (update, replace,
     * merge onto an existing item) always fits and adds no id: its target keeps its state.
     */
    fun placeArrivals(costs: List<Int>, usable: Int, isPro: Boolean): List<Placement> {
        count("usable", usable)
        costs.forEach { count("cost", it) }
        if (isPro) return costs.map { Placement.USABLE }
        var remaining = maxOf(0, FREE_LIMIT - usable)
        return costs.map { cost ->
            if (cost <= remaining) {
                remaining -= cost
                Placement.USABLE
            } else Placement.LOCKED
        }
    }
}
