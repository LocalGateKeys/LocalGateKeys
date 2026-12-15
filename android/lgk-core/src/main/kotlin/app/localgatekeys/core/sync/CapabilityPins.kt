package app.localgatekeys.core.sync

import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.primitives.Identifier

/**
 * Where this device keeps its capability pins (desktop `sync/capability_pins.py`): device-local, never in the vault, a
 * sync file or a backup (the app: a file in `noBackupFilesDir`).
 */
interface CapabilityPinStore {
    /** The stored bytes (at most [CapabilityPins.MAX_BYTES] + 1), or null when there is none. */
    fun read(): ByteArray?

    /** Replace the stored bytes atomically. */
    fun write(data: ByteArray)
}

/**
 * Which features this device no longer accepts first-kind capability files for, per sync group ([FeatureCapability]).
 * Once every other current member of a folder group has a valid second-kind file for a feature, the feature is pinned
 * for (group, this device): from then on only the second kind counts there.
 *
 * Format (the same as the desktop file): `{"version":1,"pins":{<group_id>:{<device_id>:[<feature>,...]}}}`. Everything
 * fails soft: a missing, unreadable, oversized or damaged store, or a wrong-typed entry, reads as "no pin", which is the
 * behaviour before pins existed. A failed write keeps the old bytes.
 *
 * [enabled] is false for now (desktop `capability_pins.ENABLED`): every app writes and accepts second-kind files, but
 * nothing is pinned or read as pinned, so first-kind files keep counting everywhere. A pinned group counts a member
 * whose app writes only first-kind files as not capable, and every app released before second-kind files existed is
 * such a member: turn this on only once every platform's released app has written second-kind files for a while
 * (`docs/PENDING.md`).
 */
object CapabilityPins {
    const val VERSION: Long = 1
    const val MAX_BYTES = 64 * 1024

    /** At most this many (group, device) entries; past it no new pin is stored (the window stays open there). */
    const val MAX_ENTRIES = 256
    val FEATURES: Set<String> = FeatureCapability.Feature.values().mapNotNull { it.pinName }.toSet()

    /** Whether pins are stored and honoured (class comment). Off: [load] is empty and [add] stores nothing. Tests turn it on. */
    @Volatile
    internal var enabled: Boolean = false

    internal fun parse(raw: ByteArray?): Map<String, Map<String, Set<String>>> {
        if (raw == null || raw.size > MAX_BYTES) return emptyMap()
        val doc = try {
            CanonicalJson.parse(raw) as? JsonValue.Obj
        } catch (e: Exception) {
            null
        } ?: return emptyMap()
        if ((doc.fields["version"] as? JsonValue.Int)?.v != VERSION) return emptyMap()
        val pins = doc.fields["pins"] as? JsonValue.Obj ?: return emptyMap()
        val out = LinkedHashMap<String, Map<String, Set<String>>>()
        for ((groupId, devices) in pins.fields) {
            if (!Identifier.isValid(groupId) || devices !is JsonValue.Obj) continue
            val kept = LinkedHashMap<String, Set<String>>()
            for ((deviceId, features) in devices.fields) {
                if (!Identifier.isValid(deviceId) || features !is JsonValue.Arr) continue
                val set = features.items.mapNotNull { (it as? JsonValue.Str)?.v }.filter { it in FEATURES }.toSortedSet()
                if (set.isNotEmpty()) kept[deviceId] = set
            }
            if (kept.isNotEmpty()) out[groupId] = kept
        }
        return out
    }

    private fun read(store: CapabilityPinStore): Map<String, Map<String, Set<String>>> = try {
        parse(store.read())
    } catch (e: Exception) {
        emptyMap()
    }

    /** The features [deviceId] pinned in [groupId] (empty when none, or when the store cannot be read). */
    fun load(store: CapabilityPinStore?, groupId: String, deviceId: String): Set<String> =
        if (store == null || !enabled) emptySet() else read(store)[groupId]?.get(deviceId) ?: emptySet()

    /** Pins [features] for ([groupId], [deviceId]); whether the store now holds them. Never throws. */
    fun add(store: CapabilityPinStore?, groupId: String, deviceId: String, features: Set<String>): Boolean {
        val new = features.filter { it in FEATURES }.toSet()
        if (store == null || !enabled || new.isEmpty() || !Identifier.isValid(groupId) || !Identifier.isValid(deviceId)) return false
        return try {
            val pins = read(store).mapValues { it.value.toMutableMap() }.toMutableMap()
            val have = pins[groupId]?.get(deviceId) ?: emptySet()
            if (have.containsAll(new)) return true
            if (have.isEmpty() && pins.values.sumOf { it.size } >= MAX_ENTRIES) return false
            pins.getOrPut(groupId) { mutableMapOf() }[deviceId] = (have + new).toSortedSet()
            val json = JsonValue.Obj(
                mapOf(
                    "version" to JsonValue.Int(VERSION),
                    "pins" to JsonValue.Obj(
                        pins.mapValues { (_, devices) ->
                            JsonValue.Obj(devices.mapValues { (_, f) -> JsonValue.Arr(f.sorted().map { JsonValue.Str(it) }) })
                        },
                    ),
                ),
            )
            store.write(CanonicalJson.encode(json, Dialect.UTF8))
            true
        } catch (e: Exception) {
            false
        }
    }
}
