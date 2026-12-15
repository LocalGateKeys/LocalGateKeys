package app.localgatekeys.wear

import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.concurrent.futures.ResolvableFuture
import androidx.wear.protolayout.LayoutElementBuilders
import androidx.wear.protolayout.ResourceBuilders
import androidx.wear.protolayout.TimelineBuilders
import androidx.wear.tiles.EventBuilders
import androidx.wear.tiles.RequestBuilders
import androidx.wear.tiles.TileBuilders
import androidx.wear.tiles.TileService
import com.google.common.util.concurrent.ListenableFuture

/**
 * Sub-plan 06: the pinned-codes tile. Bound only by the system's tile host (BIND_TILE_PROVIDER, see the manifest).
 *
 * It draws what [WatchCodesStore] holds: each code only while it is valid (the timeline hides each code's digits at its
 * own expiry, so no expired code stays on screen), the last known titles with their age when the phone is
 * out of reach, and no titles at all after the phone's vault locked. A locked watch never gets digits. Being shown,
 * added or tapped asks the phone for fresh codes.
 */
class CodesTileService : TileService() {
    /** The screen going off (the watch about to lock): the tile is drawn again, so digits never wait for the lock. */
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            try {
                TileService.getUpdater(context).requestUpdate(CodesTileService::class.java)
            } catch (e: Exception) {
                // the capped timeline still hides the digits soon
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        try {
            registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF))
        } catch (e: Exception) {
            // best effort: the visible entry is capped anyway
        }
    }

    override fun onDestroy() {
        try {
            unregisterReceiver(screenOff)
        } catch (e: Exception) {
            // not registered
        }
        super.onDestroy()
    }

    override fun onTileRequest(requestParams: RequestBuilders.TileRequest): ListenableFuture<TileBuilders.Tile> {
        if (requestParams.currentState.lastClickableId == CodesTileLayout.CLICK_REFRESH) PhoneCodesClient.requestCodes(this)
        return immediate(tile(this, System.currentTimeMillis()))
    }

    override fun onTileResourcesRequest(requestParams: RequestBuilders.ResourcesRequest): ListenableFuture<ResourceBuilders.Resources> =
        immediate(ResourceBuilders.Resources.Builder().setVersion(RESOURCES_VERSION).build())

    override fun onTileAddEvent(requestParams: EventBuilders.TileAddEvent) {
        PhoneCodesClient.requestCodes(this)
    }

    override fun onTileEnterEvent(requestParams: EventBuilders.TileEnterEvent) {
        PhoneCodesClient.requestCodes(this)
    }

    companion object {
        private const val RESOURCES_VERSION = "1"

        /** The system asks again this often; a message from the phone asks at once. */
        const val FRESHNESS_MILLIS = 30_000L

        /** The longest digits show from one check of the watch's lock (the tile is then asked for again). */
        const val VISIBLE_MILLIS = 15_000L

        private fun <T> immediate(value: T): ListenableFuture<T> = ResolvableFuture.create<T>().also { it.set(value) }

        fun tile(context: Context, nowMillis: Long): TileBuilders.Tile {
            val input = WatchCodesStore.of(context).input()
            val watchLocked = context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked != false
            val texts = ResourceTexts(context)
            // Digits show until each code's own validity ends, re-checked against the watch's lock every
            // [VISIBLE_MILLIS]: the timeline hides them then, and the tile is asked for again at that moment.
            val spans = CodesTileLayout.timeline(input, watchLocked, nowMillis, VISIBLE_MILLIS)
            val timeline = TimelineBuilders.Timeline.Builder()
            for (span in spans) timeline.addTimelineEntry(entry(CodesTileLayout.layout(span.model, texts), span.startMillis, span.endMillis))
            return TileBuilders.Tile.Builder()
                .setResourcesVersion(RESOURCES_VERSION)
                .setFreshnessIntervalMillis(CodesTileLayout.freshnessMillis(spans, nowMillis, FRESHNESS_MILLIS))
                .setTileTimeline(timeline.build())
                .build()
        }

        private fun entry(root: LayoutElementBuilders.LayoutElement, start: Long?, end: Long?): TimelineBuilders.TimelineEntry {
            val b = TimelineBuilders.TimelineEntry.Builder().setLayout(LayoutElementBuilders.Layout.fromLayoutElement(root))
            if (start != null || end != null) {
                val interval = TimelineBuilders.TimeInterval.Builder()
                if (start != null) interval.setStartMillis(start)
                if (end != null) interval.setEndMillis(end)
                b.setValidity(interval.build())
            }
            return b.build()
        }
    }
}

/** The tile's words from this app's string resources (the watch's language). */
class ResourceTexts(private val context: Context) : TileTexts {
    override fun noData() = context.getString(R.string.tile_no_data)
    override fun locked() = context.getString(R.string.tile_locked)
    override fun lockedImmediately() = context.getString(R.string.tile_locked_immediately)
    override fun empty() = context.getString(R.string.tile_empty)
    override fun watchLocked() = context.getString(R.string.tile_watch_locked)
    override fun updatedNow() = context.getString(R.string.tile_updated_now)
    override fun updatedMinutes(n: Long) = context.getString(R.string.tile_updated_minutes, n)
    override fun updatedHours(n: Long) = context.getString(R.string.tile_updated_hours, n)
    override fun updatedDays(n: Long) = context.getString(R.string.tile_updated_days, n)
}
