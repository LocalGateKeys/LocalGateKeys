extension Keyring {
    /// This device's entry in `ring` (authenticated under `gk`) with its name sealed again as `name`; nothing else
    /// changes (keys, wrap, proof, `added_at`, `prev_mac`), the MAC is recomputed. Nil when the stored name already
    /// reads `name` or `deviceID` is not listed. Members track one another by id, so the others take the new name on
    /// their next run without a member-added or member-dropped warning.
    public static func renamed(_ ring: JSONValue, gk: GroupKey, deviceID: String, name: String,
                               random: RandomSource) throws -> JSONValue? {
        _ = try checkName(name)
        guard macOK(ring, key: gk) else { throw KeyringError("tampered", "keyring MAC does not verify under the group key") }
        if case .some(.some(let current)) = memberNames(ring, key: gk)[deviceID], current == name { return nil }
        var body = obj(ring)
        var members = arr(body["members"])
        guard let i = members.firstIndex(where: { str(obj($0)["device_id"]) == deviceID }) else { return nil }
        var entry = obj(members[i])
        entry["name_ct"] = .string(try sealName(gk, deviceID: deviceID, name: name, random: random))
        members[i] = .object(entry)
        body["members"] = .array(members)
        return try finish(body, key: gk)
    }
}
