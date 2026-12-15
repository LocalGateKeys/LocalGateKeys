package app.localgatekeys.android.sync

import app.localgatekeys.android.trash.LocalDataHosting
import app.localgatekeys.core.sync.SyncIssue

/** What one sync run found (Swift `SyncRunResult`). */
data class SyncRunResult(
    val issues: List<SyncIssue> = emptyList(),
    val conflicts: Int = 0,
    val ran: Boolean = false,
    /** The run ended with the store still open: republish the autofill identities (through the ordered chain). */
    val publish: Boolean = false,
    /**
     * The share groups' runs after the personal group (sub-plan 07); null when none ran (no share, or no Recently
     * deleted to put a share's deletes in yet: then each group says so).
     */
    val shares: ShareRuns.Runs? = null,
    /** Entries and items whose concurrent edits were combined without a conflict copy (field merge). */
    val merged: Int = 0,
)

/**
 * What share runs need from the app for one coordinator run (sub-plan 07): Pro (read once, when the run starts) and
 * Recently deleted, which takes every live item a share commit removes.
 */
class ShareHost(val isPro: Boolean, val local: LocalDataHosting) {
    override fun toString(): String = "ShareHost(pro=$isPro)"
}
