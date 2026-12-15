package app.localgatekeys.android.sync

import app.localgatekeys.core.sync.AttachmentVault
import app.localgatekeys.android.backup.BackupPasswordCheck
import app.localgatekeys.android.pro.LicenseKeys
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.keyring.ShareKeyring
import app.localgatekeys.android.vault.SecretSlots
import app.localgatekeys.android.vault.VaultCounterStore
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.lan.HelloCounterSource
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.SystemClock
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.primitives.UnixClock
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.CapabilityPinStore
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay

/**
 * Called after every sync run and every local commit, so an autofill index can match the vault (the iPhone's
 * `AutoFillIdentityRefreshing` / QuickType). Android v1 has none: [NONE]. Kept as a seam for the autofill part.
 */
fun interface AutoFillIdentityRefreshing {
    suspend fun syncDidFinish(store: ItemStore)

    companion object {
        val NONE = AutoFillIdentityRefreshing { }
    }
}

/**
 * What the coordinator needs (Swift `SyncDependencies`). [slots]: only the sync slots of the unlocked vault (paired
 * peer, install id, peer counters, folder URI; the hello counter is the LAN transport's). [io]: where the blocking
 * folder, store and socket work runs (never the coordinator's own thread).
 */
data class SyncDependencies(
    val slots: SecretSlots,
    val folders: FolderOpening,
    val lan: LanTransporting,
    val autoFill: AutoFillIdentityRefreshing = AutoFillIdentityRefreshing.NONE,
    val random: RandomSource,
    val clock: UnixClock,
    val licenseKeys: Map<String, ByteArray>,
    /** This phone's default name (the model name in the app): used when no name is stored in Settings. */
    val deviceName: String = SyncWording.DEVICE_NAME,
    /** The "Device name" setting (null: unset). Read on each use, so a rename applies to the next setup or run. */
    val storedName: () -> String? = { null },
    /** Stores the "Device name" setting (null: unset). */
    val saveStoredName: (String?) -> Unit = {},
    val newIdentity: (RandomSource) -> DeviceIdentity = { DeviceIdentity.generate(random = it) },
    /** Waits before a sync triggered by an edit (debounce). */
    val sleep: suspend (Long) -> Unit = { delay(it) },
    val editDebounceMillis: Long = 2_000,
    /** This phone's Wi-Fi IPv4 subnet, read before a pairing dial (null: unknown, nothing is compared). */
    val localSubnet: () -> IPv4Subnet? = { null },
    val io: CoroutineDispatcher = Dispatchers.IO,
    /** The open vault's attachment files (attachment sync); null: documents are neither received nor published. */
    val attachments: AttachmentVault? = null,
    /** The removal watch file (device removal); null: none is kept (tests). */
    val removalWatch: RemovalWatchFile? = null,
    /**
     * A folder run reported a verified `removal-notice`. Called on the coordinator's thread and must not wait for the
     * coordinator (the app launches the erase check in its own scope: the erase ends this coordinator first).
     */
    val onRemovalNotice: () -> Unit = {},
    /** The sync password rule for a new sync password (desktop `_check_password`: 12+ characters, Strong). */
    val strongSyncPassword: (String) -> Boolean = { Keyring.isStrongSyncPassword(it, BackupPasswordCheck.estimator) },
    /**
     * The share password rule (sub-plan 07; the sync password rule: 12+ characters, Strong): what `ShareGroups.create`
     * and `ShareGroups.removeMember` get, never a rule that lets every password through.
     */
    val strongSharePassword: (String) -> Boolean = { ShareKeyring.isStrongPassword(it, BackupPasswordCheck.estimator) },
    /**
     * The unlock's hello counter source ([live]): the Wi-Fi host answers with it too, so hello counters keep increasing
     * across both directions. null: no host (tests).
     */
    val counters: HelloCounterSource? = null,
    /**
     * "Sync automatically" (Settings, default on). Off: the unlock, the return to the app and an edit start no run;
     * "Sync now" and pull-to-refresh still do.
     */
    val autoSync: () -> Boolean = { true },
    /** This phone's capability pins ([CapabilityPinFile]); null: none is kept, first-kind capability files always count (tests). */
    val capabilityPins: CapabilityPinStore? = null,
) {
    /** The stored "Device name" when valid, else null ([DeviceNames.clean]). */
    fun storedOwnName(): String? = runCatching { storedName() }.getOrNull()?.let { DeviceNames.clean(it) }

    /** The name sent for new setups and over Wi-Fi: the stored name, else [deviceName] ([DeviceNames.effective]). */
    fun ownName(): String = DeviceNames.effective(storedOwnName(), deviceName)

    /** Never shows the slots, keys or licence keys. */
    override fun toString(): String = "SyncDependencies(deviceName=$deviceName, editDebounceMillis=$editDebounceMillis)"

    companion object {
        /**
         * The app's dependencies for one unlocked vault: one [HelloCounterSource] over that vault's sealed counter slots,
         * shared by every LAN exchange of the unlock (core rule: one source per counter store). The app passes its
         * socket transport as [lan] and its [SafFolderOpener] as [folders]; the defaults reach nothing and open no folder.
         */
        fun live(
            slots: SecretSlots,
            lan: (HelloCounterSource, RandomSource, UnixClock) -> LanTransporting = { _, _, _ -> LanTransporting.UNAVAILABLE },
            folders: FolderOpening = FolderOpening.UNAVAILABLE,
            localSubnet: () -> IPv4Subnet? = { null },
            attachments: AttachmentVault? = null,
            removalWatch: RemovalWatchFile? = null,
            onRemovalNotice: () -> Unit = {},
            autoSync: () -> Boolean = { true },
            deviceName: String = SyncWording.DEVICE_NAME,
            storedName: () -> String? = { null },
            saveStoredName: (String?) -> Unit = {},
            capabilityPins: CapabilityPinStore? = null,
        ): SyncDependencies {
            val clock = SystemClock()
            val random = SystemRandomSource()
            val counters = HelloCounterSource(VaultCounterStore(slots), clock)
            return SyncDependencies(
                slots = slots, folders = folders, lan = lan(counters, random, clock), random = random, clock = clock,
                licenseKeys = LicenseKeys.production, localSubnet = localSubnet, attachments = attachments,
                removalWatch = removalWatch, onRemovalNotice = onRemovalNotice, counters = counters, autoSync = autoSync,
                deviceName = DeviceNames.effective(null, deviceName), storedName = storedName, saveStoredName = saveStoredName,
                capabilityPins = capabilityPins,
            )
        }
    }
}
