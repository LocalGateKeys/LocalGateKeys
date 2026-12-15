package app.localgatekeys.core.lan

/**
 * At most one Wi-Fi exchange at a time per pair of devices (desktop `lan_sync.PeerExchanges`, 2026-11-21).
 *
 * Two exchanges in opposite directions at once let a view built before a save arrive after a newer generation of the same
 * device was seen, which reads as a rollback. So, per (own id, peer id): while this device's own exchange with a peer is in
 * flight it answers that peer's requests with `error` `busy`, and while it serves a peer (a request within [quietMillis])
 * it starts none to it (the run is skipped; the next scheduled one goes ahead). A new initiator ends its run quietly on
 * `busy`; an older build reports "refused" once. Thread-safe.
 */
class LanExchanges(
    private val quietMillis: Long = SERVE_QUIET_MILLIS,
    private val monotonic: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private val flight = HashSet<String>()
    private val served = HashMap<String, Long>()

    private fun key(own: String, peer: String) = own + "\u0000" + peer

    /** Starts this device's own exchange with [peer]; false (skip the run) while one is in flight or [peer] was just served. */
    @Synchronized
    fun begin(own: String, peer: String): Boolean {
        val k = key(own, peer)
        if (k in flight) return false
        val last = served[k]
        if (last != null && monotonic() - last < quietMillis) return false
        flight.add(k)
        return true
    }

    @Synchronized
    fun end(own: String, peer: String) {
        flight.remove(key(own, peer))
    }

    /** Notes a request from [peer]; false when this device's own exchange with it is in flight (answer `busy`). */
    @Synchronized
    fun serve(own: String, peer: String): Boolean {
        val k = key(own, peer)
        if (k in flight) return false
        served[k] = monotonic()
        if (served.size > 4 * LanPeers.MAX_PEERS) served.minByOrNull { it.value }?.key?.let { served.remove(it) }
        return true
    }

    companion object {
        const val BUSY_REASON = "busy"
        const val SERVE_QUIET_MILLIS: Long = 10_000

        /** The process-wide record (keys include the own device id). */
        val shared = LanExchanges()
    }
}
