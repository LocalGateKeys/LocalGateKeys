package app.localgatekeys.android.pro

import app.localgatekeys.android.unlock.UnlockCredential
import app.localgatekeys.android.unlock.UnlockedVault
import app.localgatekeys.android.unlock.Unlocker
import app.localgatekeys.core.pro.LockedItems
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The open vault's items waiting for Pro (contract 2026-12-01 "free-import-locked-items", L1 to L4): the one place every
 * reader of item secrets asks. A waiting item is listed with its metadata only (title, kind, website, username, tags,
 * collections, favourite, dates, icon); its secrets are never shown, copied, filled, edited, shared or offered to the
 * system (autofill, Credential Manager, passkeys, widgets, tile). Delete and export stay available.
 *
 * Secure by default: the list is loaded by the unlocker itself ([loadingOn]) BEFORE the vault becomes visible to any
 * screen, service or widget, and every write of the local data updates it at once ([written]). The defaults of the
 * gates that read items ([ItemLimit], `AccessGate`, `VaultItem.items`, `FillIndex.build`, ...) read [ids], so a caller
 * that forgets to pass the list still refuses a waiting item rather than releasing it.
 *
 * Which items wait comes ONLY from the stored list (never from a count), so an item the user already uses can never
 * become waiting (invariant I1). Pro: [isWaiting] is false for everything the moment the app knows (the [isPro] seam is
 * the app's [ProModel]); the app also deletes the list for good the first time it sees Pro (L3), so a later refund or
 * expiry locks nothing.
 *
 * Protection level: the list lives in the vault's own encrypted local data; anyone who can decrypt their own vault, or
 * who runs an older build, gets every item usable, and export of waiting items is allowed by design. This protects a
 * commercial gate (fill, copy, codes), not secrecy.
 */
object WaitingItems {
    private class Current(val directory: File?, val ids: Set<String>)

    @Volatile private var current = Current(null, emptySet())

    /** The app's knowledge of Pro (the app: `ProModel.isPro`). Tests leave it false. */
    @Volatile var isPro: () -> Boolean = { false }

    /** The open vault's waiting ids (empty when none, when locked, and on Pro). */
    val ids: Set<String> get() = if (proNow()) emptySet() else current.ids

    /** The waiting ids as stored, whatever the plan (for the L3 clear and the free-place count). */
    val stored: Set<String> get() = current.ids

    /** May [id]'s secrets be shown, copied, filled or edited? Contract rule 1, `mayUse`. */
    fun isWaiting(id: String): Boolean = !LockedItems.mayUse(id, current.ids, proNow())

    private fun proNow(): Boolean = try {
        isPro()
    } catch (e: Exception) {
        false
    }

    /** The vault in [directory] opened with [ids] waiting (null: unreadable, read as none, as the contract's fail open). */
    fun opened(directory: File, ids: List<String>?) {
        current = Current(directory.absoluteFile, (ids ?: emptyList()).toSet())
    }

    /** The local data in [directory] was written with [ids] waiting; ignored unless it is the open vault's. */
    fun written(directory: File?, ids: List<String>) {
        val c = current
        if (directory == null || c.directory == null || c.directory != directory.absoluteFile) return
        current = Current(c.directory, ids.toSet())
    }

    /** The vault locked: nothing is open, nothing is listed. */
    fun closed() {
        current = Current(null, emptySet())
    }

    /** Tests: [ids] wait in an open vault with no file behind it. */
    fun setForTest(ids: Collection<String>, directory: File? = null) {
        current = Current(directory?.absoluteFile, ids.toSet())
    }

    /**
     * [inner] with the waiting list loaded from the opened vault's local data ([read]: its folder and the list in it)
     * before the vault is handed to anyone, and dropped at lock.
     */
    fun loadingOn(inner: Unlocker, read: (UnlockedVault) -> Pair<File, List<String>?>): Unlocker = object : Unlocker by inner {
        override suspend fun unlock(reason: String): UnlockedVault = loaded(inner.unlock(reason))

        override suspend fun unlock(reason: String, credential: UnlockCredential): UnlockedVault = loaded(inner.unlock(reason, credential))

        override fun lock() {
            closed()
            inner.lock()
        }

        private suspend fun loaded(v: UnlockedVault): UnlockedVault {
            val (dir, ids) = withContext(Dispatchers.IO) {
                try {
                    read(v)
                } catch (e: Exception) {
                    null
                }
            } ?: return v.also { closed() }
            opened(dir, ids)
            return v
        }
    }
}
