package app.localgatekeys.core.keyring

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.Keyring.arr
import app.localgatekeys.core.keyring.Keyring.obj
import app.localgatekeys.core.keyring.Keyring.str
import app.localgatekeys.core.primitives.RandomSource

/** The rename writer (Swift `Keyring.renamed`). */
object KeyringRename {
    /**
     * This device's entry in [ring] (authenticated under [gk]) with its name sealed again as [name]; nothing else changes
     * (keys, wrap, proof, `added_at`, `prev_mac`), the MAC is recomputed. Null when the stored name already reads [name]
     * or [deviceId] is not listed. A ring whose MAC does not verify is refused (`tampered`).
     */
    fun renamed(ring: JsonValue, gk: GroupKey, deviceId: String, name: String, random: RandomSource): JsonValue? {
        MemberNames.checkName(name)
        if (!Keyring.macOk(ring, gk)) throw KeyringException("tampered", "keyring MAC does not verify under the group key")
        if (MemberNames.memberNames(ring, gk)[deviceId] == name) return null
        val body = LinkedHashMap(obj(ring))
        val members = arr(body["members"]).toMutableList()
        val i = members.indexOfFirst { str(obj(it)["device_id"]) == deviceId }
        if (i < 0) return null
        val entry = LinkedHashMap(obj(members[i]))
        entry["name_ct"] = JsonValue.Str(MemberNames.sealName(gk, deviceId, name, random))
        members[i] = JsonValue.Obj(entry)
        body["members"] = JsonValue.Arr(members)
        return Keyring.finish(body, gk)
    }
}
