package app.localgatekeys.android.generator

import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.android.vault.VaultItem
import app.localgatekeys.core.password.GeneratedHistoryRules
import app.localgatekeys.core.password.GeneratedHistoryRules.Entry
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.sync.ItemStore

/**
 * Recently generated passwords of the open vault (contract 2026-12-01 G3, G4, G8): the list in this vault's encrypted,
 * never-synced local data ([LocalDataHosting]), so a duress vault keeps its own list and a locked vault (null local
 * data) shows and records nothing. The rules are [GeneratedHistoryRules].
 *
 * Blocking (reads the store, writes the local data file): call off the main thread. Never logs values. Failures to save
 * are swallowed: a password that could not be kept is never an error shown over the generator.
 */
class GeneratedHistory(
    private val local: LocalDataHosting,
    /** The current passwords of this vault's saved, not-deleted logins (G2), travel-hidden ones included. */
    private val savedPasswords: () -> Collection<String>,
    private val random: RandomSource,
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    constructor(local: LocalDataHosting, store: ItemStore, random: RandomSource, now: () -> Long = { System.currentTimeMillis() / 1000 }) :
        this(local, { savedPasswordsOf(store) }, random, now)

    /** The list to show, newest first; empty while locked. A read-only view: filters without writing (G2). */
    fun entries(): List<Entry> {
        val d = local.localData ?: return emptyList()
        if (d.generatedHistory.isEmpty()) return emptyList()
        return GeneratedHistoryRules.prune(d.generatedHistory, now(), saved())
    }

    /** G3: [value] was taken (copied, or used in the editor). False when locked, out of range or not saved. */
    fun record(value: String, origin: String? = null, label: String? = null): Boolean {
        val d = local.localData ?: return false
        val e = GeneratedHistoryRules.entry(newId(), value, now(), origin, label) ?: return false
        return write(d.copy(generatedHistory = GeneratedHistoryRules.add(d.generatedHistory, e, now(), saved())))
    }

    fun delete(id: String): Boolean {
        val d = local.localData ?: return false
        if (d.generatedHistory.none { it.id == id }) return true
        return write(d.copy(generatedHistory = GeneratedHistoryRules.prune(d.generatedHistory.filter { it.id != id }, now(), saved())))
    }

    fun clear(): Boolean {
        val d = local.localData ?: return false
        if (d.generatedHistory.isEmpty()) return true
        return write(d.copy(generatedHistory = emptyList()))
    }

    /** After an item save or a sync apply: removes the entries a saved login now has (G2). Writes only on a change. */
    fun pruneSaved(): Boolean {
        val d = local.localData ?: return false
        if (d.generatedHistory.isEmpty()) return true
        val kept = GeneratedHistoryRules.prune(d.generatedHistory, now(), saved())
        if (kept == d.generatedHistory) return true
        return write(d.copy(generatedHistory = kept))
    }

    private fun saved(): Collection<String> = try {
        savedPasswords()
    } catch (e: Exception) {
        emptyList()
    }

    private fun write(d: app.localgatekeys.android.trash.LocalData): Boolean = try {
        local.commitLocalData(d)
        true
    } catch (e: Exception) {
        false
    }

    private fun newId(): String = random.bytes(8).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    override fun toString(): String = "GeneratedHistory"

    companion object {
        /**
         * G2: the current `password` of every live login in [store] (not the trash, not history, not other fields), items
         * waiting for Pro included: this only prunes the generator's own history, nothing is shown or copied.
         */
        fun savedPasswordsOf(store: ItemStore): List<String> =
            VaultItem.items(store.load(), waiting = { false }).filter { it.isLogin }.mapNotNull { it.copyablePassword }
    }
}
