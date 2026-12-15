package app.localgatekeys.android.sync

/** Announces `_lgksync._tcp` [name] at [port] with the TXT record [txt]; returns what withdraws it (null: none). */
internal fun interface ServiceAnnouncer {
    fun announce(name: String, port: Int, txt: Map<String, String>): AutoCloseable?
}
