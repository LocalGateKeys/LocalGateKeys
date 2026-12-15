package app.localgatekeys.android.sync

import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.sync.SyncCoordinator.Phase
import app.localgatekeys.android.sync.SyncCoordinator.Trigger
import app.localgatekeys.android.unlock.TestClock
import app.localgatekeys.android.vault.SecretSlots
import app.localgatekeys.android.vault.Slot
import app.localgatekeys.android.vault.VaultCounterStore
import app.localgatekeys.core.lan.LanPeerNotAnswering
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.lan.Enrollment
import app.localgatekeys.core.lan.LanAddress
import app.localgatekeys.core.lan.LanEndpoint
import app.localgatekeys.core.lan.LanSyncException
import app.localgatekeys.core.lan.LanTransportException
import app.localgatekeys.core.lan.PairingOffer
import app.localgatekeys.core.lan.PinnedPeer
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.SystemRandomSource
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.group.ViewFile
import app.localgatekeys.core.group.ViewSignature
import app.localgatekeys.core.engine.ItemState
import app.localgatekeys.android.trash.InMemoryLocalData
import app.localgatekeys.android.trash.LocalData
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.sync.CollectionCatalog
import app.localgatekeys.core.sync.CollectionStates
import app.localgatekeys.core.sync.FolderAccess
import app.localgatekeys.core.sync.ShareGroups
import app.localgatekeys.core.sync.SyncIssue
import app.localgatekeys.android.ui.sync.RemovalText
import app.localgatekeys.android.ui.sync.RemoveStep
import app.localgatekeys.core.sync.FolderLayout
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.SyncGroupState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Port of `ios/LocalGateKeysTests/SyncCoordinatorTests.swift` (the coordinator part; `PairedConnectorTests` belong to
 * the socket transport, Task 11). The coordinator is confined to its scope's thread like the iPhone's @MainActor:
 * each test runs on runBlocking's event loop and hands the coordinator a scope on that loop.
 */
class SyncCoordinatorTest {
    @get:Rule val tmp = TemporaryFolder()

    private lateinit var slots: SecretSlots
    private lateinit var lan: FakeLan
    private lateinit var folder: MemoryFolder
    private lateinit var folders: FakeFolders
    private lateinit var autoFill: CountingAutoFill
    private lateinit var clock: TestClock
    private lateinit var sleeper: NoSleep
    private val scopes = ArrayList<CoroutineScope>()
    private val created = ArrayList<SyncCoordinator>()

    @Before fun setUp() {
        slots = SecretSlots(tmp.newFile("secrets.bin").also { it.delete() }, ByteArray(32) { 3 }, SystemRandomSource())
        lan = FakeLan(); folder = MemoryFolder(); folders = FakeFolders(folder)
        autoFill = CountingAutoFill(); clock = TestClock(SyncVectors.lanNow()); sleeper = NoSleep()
    }

    @After fun tearDown() {
        created.forEach { it.shutdown() }
        scopes.forEach { it.cancel() }
    }

    private fun test(body: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60_000) { body() } }

    /** A coordinator on the test's event loop (its "main thread"). */
    private fun CoroutineScope.coordinator(store: ItemStore, deps: SyncDependencies = deps()): SyncCoordinator {
        val scope = CoroutineScope(coroutineContext.minusKey(Job) + SupervisorJob())
        scopes.add(scope)
        return SyncCoordinator(store, deps, scope, EnglishTxt()).also { created.add(it) }
    }

    /** The "Sync automatically" setting the coordinators under test read. */
    private var autoSync = true

    private fun deps(identity: DeviceIdentity? = null): SyncDependencies {
        var d = SyncDependencies(
            autoSync = { autoSync },
            slots = slots, folders = folders, lan = lan, autoFill = autoFill, random = SystemRandomSource(), clock = clock,
            licenseKeys = emptyMap(), sleep = sleeper.fn, deviceName = SyncVectors.DEVICE_NAME,
        )
        if (identity != null) d = d.copy(newIdentity = { identity })
        return d
    }

    private suspend fun until(what: String = "condition", cond: () -> Boolean) {
        try {
            withTimeout(20_000) { while (!cond()) delay(1) }
        } catch (e: Exception) {
            throw AssertionError("timed out waiting for $what", e)
        }
    }

    private suspend fun settle(rounds: Int = 50) {
        repeat(rounds) { yield(); delay(1) }
    }

    /** The desktop's inviter (A) side of the vector enrollment: checks B's request, answers with the recorded reply. */
    private fun inviterAnswers() {
        val offer = PairingOffer.parseQr(SyncVectors.qrText())
        val a = SyncVectors.identity("A")
        val reply = SyncVectors.data("lan/enroll_reply_no_endpoint.bin")
        lan.enrollReply = { request ->
            val opened = Enrollment.openRequest(offer, a, request)
            assertNull(opened.endpoint) // a phone announces no endpoint
            reply
        }
    }

    /** A phone joined by QR (vector group, identity B, paired with A at the offer endpoint). */
    private suspend fun CoroutineScope.qrJoined(store: LockedStore): SyncCoordinator {
        inviterAnswers()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        val ok = c.joinByQr(SyncVectors.qrText())
        assertTrue(c.actionError.value ?: "", ok)
        return c
    }

    /**
     * The epoch-1 folder as apps before keyring format 2 left it (Swift `seedEpoch1Folder` on main): `keyring_v1_epoch1.json`
     * (members without signing keys) and unsigned A/B/C views. The format-2 `keyring_epoch1.json` lists every member's
     * signing key, so A/B/C's unsigned views would be refused.
     */
    private fun seedEpoch1Folder() {
        folder.put("LocalGateKeys Sync/keyring.lgkkeys", SyncVectors.data("keyring_v1_epoch1.json"))
        for (who in listOf("A", "B", "C")) {
            val id = SyncVectors.identity(who).deviceId
            folder.put("LocalGateKeys Sync/devices/$id.lgksync", SyncVectors.data("devices/$who.lgksync"))
        }
        clock.now = 1_790_000_000 + 1000
    }

    private fun folderUri(): String? = slots.read(Slot.FOLDER_URI)?.toString(Charsets.UTF_8)

    // MARK: AutoFill identities (an Android no-op in the app; the seam keeps the iPhone's order and lock rules)

    @Test fun identity_updates_run_in_order_and_stop_after_shutdown() = test {
        val c = coordinator(LockedStore(StoreSnapshot()))
        c.identitySettingsChanged(); c.identitySettingsChanged()
        c.shutdownAndWait()
        val after = autoFill.calls
        assertTrue(after <= 2)
        c.identitySettingsChanged()
        c.shutdownAndWait()
        assertEquals("nothing republishes after shutdown", after, autoFill.calls)
    }

    @Test fun not_joined_sync_still_publishes_identities() = test {
        val (id, wrapper) = noteRecord(1)
        val store = LockedStore(StoreSnapshot(records = mapOf(id to wrapper), revision = 1))
        val c = coordinator(store)
        c.sync(Trigger.APP_OPEN) // unlock
        assertEquals("unlock publishes the identities even when this phone never joined", 1, autoFill.calls)
        assertEquals(0, lan.exchanges)
    }

    @Test fun local_commit_publishes_identities_at_once_and_never_after_lock() = test {
        val d = deps().copy(sleep = { delay(3_600_000) }) // the debounced sync never fires
        val c = coordinator(LockedStore(), d)
        c.noteLocalEdit()
        c.identitiesSettled()
        assertEquals("an editor save/delete republishes without waiting for sync", 1, autoFill.calls)
        c.noteLocalEdit()
        c.identitiesSettled()
        assertEquals(2, autoFill.calls)
        assertEquals(0, lan.exchanges)
        c.shutdown()
        c.noteLocalEdit()
        c.identitiesSettled()
        assertEquals("nothing republishes after lock", 2, autoFill.calls)
    }

    @Test fun sync_publishes_after_a_queued_identity_update_never_alongside() = test {
        val gated = GatedAutoFill()
        val c = coordinator(LockedStore(), deps().copy(autoFill = gated))
        c.refreshIdentities() // a settings change, held mid-publish
        until("held publish") { gated.waiting == 1 }
        val run = async { c.sync(Trigger.APP_OPEN) } // not joined: the run publishes too
        settle()
        assertEquals("the run's publish waits for the update queued before it", 1, gated.calls)
        gated.release()
        run.await()
        assertEquals(2, gated.calls)
        assertEquals(1, gated.maxConcurrent)
    }

    // MARK: joining

    @Test fun join_by_qr_enrolls_pins_the_inviter_and_runs_the_first_sync() = test {
        val a = SyncVectors.identity("A")
        val (id, wrapper) = noteRecord(1, title = "From PC")
        val fromPC = peerStates(mapOf(id to wrapper), a.deviceId, clock.now)
        lan.exchange = { fromPC }
        val store = LockedStore()
        val c = qrJoined(store)

        val state = store.snapshot.sync!!
        val gk = SyncVectors.lanGroupKey()
        assertEquals(gk.groupId, state.groupId); assertEquals(1L, state.epoch); assertArrayEquals(gk.key, state.key)
        assertEquals(SyncVectors.identity("B").deviceId, state.deviceId)
        assertFalse(state.hasFolder)
        assertEquals(slots.installId(), state.installId)
        val peer = slots.pairedPeer()!!
        assertEquals(PairingOffer.parseQr(SyncVectors.qrText()).inviterPeer, peer)
        assertTrue(LanAddress.isLan(peer.endpoint!!.host))
        // First sync ran: the PC's item arrived through ItemStore, AutoFill was told.
        assertEquals(1, lan.enrolls); assertEquals(1, lan.exchanges)
        assertEquals(wrapper, store.snapshot.records[id])
        assertEquals(1, autoFill.calls)
        assertEquals(Phase.IDLE, c.phase.value); assertTrue(c.membership.value.joined); assertEquals(peer, c.membership.value.peer)
        assertNotNull(c.lastSyncedAt.value); assertEquals(emptyList<SyncWording.IssueView>(), c.issues.value)
        assertNull(c.actionInfo.value) // the first sync went through: "The first sync is running" is gone
    }

    @Test fun qr_refusals_use_desktop_wording_and_leave_store_untouched() = test {
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        c.joinByQr("not a code")
        assertEquals("That is not a valid LocalGateKeys pairing code.", c.actionError.value)
        lan.enrollReply = { throw LanSocketException("connect failed") }
        c.joinByQr(SyncVectors.qrText())
        assertEquals("Could not connect to your PC. Check that it is on the same Wi-Fi as this phone and still shows its code.", c.actionError.value)
        lan.enrollReply = { Enrollment.REFUSED_MAGIC + """{"reason":"used-or-expired"}""".toByteArray() }
        c.joinByQr(SyncVectors.qrText())
        assertEquals("This pairing code was used up or expired. Show a new code.", c.actionError.value)
        lan.enrollReply = { Enrollment.REFUSED_MAGIC + """{"reason":"full"}""".toByteArray() }
        c.joinByQr(SyncVectors.qrText())
        assertEquals("The other device already has the most paired devices. Remove one there first.", c.actionError.value)
        clock.now = 1_790_000_000 + 10_000 // past the offer's expiry: refused before anything is sent
        val before = lan.enrolls
        c.joinByQr(SyncVectors.qrText())
        assertEquals("This pairing code was used up or expired. Show a new code.", c.actionError.value)
        assertEquals(before, lan.enrolls)
        assertEquals(0, store.commits); assertNull(store.snapshot.sync); assertNull(slots.pairedPeer())
    }

    // MARK: sync v2 (Enrollment version 2: the verification code and the Accept step)

    @Test fun join_shows_the_verification_code_while_the_inviter_waits_for_accept() = test {
        inviterAnswers()
        val c = coordinator(LockedStore(), deps(SyncVectors.identity("B")))
        assertNull(c.verificationCode.value)
        val gate = AsyncGate()
        lan.connectsBeforeHold = true
        lan.enrollHold = { gate.await() } // the PC has not chosen Accept yet
        val join = async { c.joinByQr(SyncVectors.qrText()) }
        until("code") { c.verificationCode.value != null }
        // B's request without an endpoint, named as in the vector: expected_lan.json reply_no_endpoint.verification_code.
        assertEquals("831498", c.verificationCode.value)
        val offer = PairingOffer.parseQr(SyncVectors.qrText())
        assertEquals(Enrollment.verificationCode(offer, SyncVectors.identity("B"), null, SyncVectors.DEVICE_NAME), c.verificationCode.value)
        until("connected hop") { c.connecting.value == null }
        assertEquals(Phase.JOINING, c.phase.value)
        gate.open()
        assertTrue(c.actionError.value ?: "", join.await())
        assertNull(c.verificationCode.value)
    }

    @Test fun the_request_carries_the_phone_name() = test {
        // Global Constraints: the device name sent when joining is the generic "Android phone" (deps default).
        val offer = PairingOffer.parseQr(SyncVectors.qrText())
        var name: String? = null
        lan.enrollReply = { r -> name = Enrollment.openRequest(offer, SyncVectors.identity("A"), r).name; throw LanSocketException("x") }
        val defaults = SyncDependencies(slots = slots, folders = folders, lan = lan, random = SystemRandomSource(), clock = clock, licenseKeys = emptyMap())
        assertEquals(SyncWording.DEVICE_NAME, defaults.deviceName)
        val c = coordinator(LockedStore(), deps(SyncVectors.identity("B")).copy(deviceName = defaults.deviceName))
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        assertEquals("Android phone", name)
    }

    @Test fun declined_and_update_needed_refusals_use_the_iphone_wording() = test {
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        lan.enrollReply = { Enrollment.REFUSED_MAGIC + """{"reason":"declined"}""".toByteArray() }
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        assertEquals(
            "The other device declined, or nobody chose Accept there in time. Show a new code there and choose Accept when both screens show the same code.",
            c.actionError.value,
        )
        assertNull(c.verificationCode.value)
        lan.enrollReply = { Enrollment.REFUSED_MAGIC + """{"reason":"update-needed"}""".toByteArray() }
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        assertEquals("Update LocalGateKeys on this phone to pair with that device.", c.actionError.value)
        assertNull(c.verificationCode.value)
        lan.enrollReply = { Enrollment.REFUSED_MAGIC + """{"reason":"something-new"}""".toByteArray() }
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        assertEquals("The other device refused the pairing. Show a new code and try again.", c.actionError.value)
        assertEquals(0, store.commits); assertNull(slots.pairedPeer())
    }

    @Test fun the_code_clears_when_the_join_is_cancelled() = test {
        val c = coordinator(LockedStore(), deps(SyncVectors.identity("B")))
        lan.enrollHold = { Thread.sleep(60_000) }
        val join = async { c.joinByQr(SyncVectors.qrText()) }
        until("code") { c.verificationCode.value != null }
        assertNotNull(c.connecting.value)
        c.cancelJoin()
        assertFalse(join.await())
        assertEquals("Pairing was cancelled.", c.actionInfo.value)
        assertNull(c.verificationCode.value)
    }

    // MARK: LAN sync v3 (a version-2 offer: commit-then-reveal, docs/formats/LAN_SYNC_V3.md 3)

    private val refusedText = "The other device refused the pairing. Show a new code and try again."

    private fun v3Enroll(): Map<String, JsonValue> = SyncVectors.json("lan/v3/enroll.json")

    private fun v3QrText(): String = String(SyncVectors.data("lan/v3/qr_payload.txt"), Charsets.UTF_8)

    private fun v3Reveal(): ByteArray = SyncVectors.hex(SyncVectors.str(v3Enroll()["reveal_hex"]))

    /** The inviter's own offer: the QR's bundle plus the reveal only the inviter holds. */
    private fun v3InviterOffer(): PairingOffer {
        val o = PairingOffer.parseQr(v3QrText())
        return PairingOffer(
            o.version, o.offerId, o.groupId, o.endpoint, o.inviterDeviceId, o.inviterSigningPublic, o.inviterExchangePublic,
            o.certificateFingerprint, o.expiresAt, o.transcriptNonce, o.pairingSecret, o.code, o.commit, v3Reveal(),
        )
    }

    private fun v3GroupKey(): GroupKey {
        val r = SyncVectors.obj(v3Enroll()["reply"])
        return GroupKey(SyncVectors.str(r["group_id"]), (r["epoch"] as JsonValue.Int).v, SyncVectors.hex(SyncVectors.str(r["key_hex"])))
    }

    /** Desktop `seal_enrollment_reply` (the inviter's key reply for an accepted request), for a live phone request. */
    private fun sealReply(offer: PairingOffer, inviter: DeviceIdentity, request: Enrollment.Request, gk: GroupKey): ByteArray {
        fun canon(m: Map<String, JsonValue>) = CanonicalJson.encode(JsonValue.Obj(m), Dialect.ASCII)
        val random = SystemRandomSource()
        val bound = java.security.MessageDigest.getInstance("SHA-256").digest(request.transcript)
        val ephPrivate = random.bytes(32)
        val shared = app.localgatekeys.core.primitives.X25519.agree(ephPrivate, request.exchangePublic)
        val secret = app.localgatekeys.core.primitives.CryptoBox.hkdf(
            shared, bound, "localgatekeys|sync|enroll-reply|v1|".toByteArray() + offer.offerId.toByteArray(), 32,
        )
        val nonce = random.bytes(12)
        val header = mapOf(
            "eph" to JsonValue.Str(Base64Std.encode(app.localgatekeys.core.primitives.X25519.publicKey(ephPrivate))),
            "nonce" to JsonValue.Str(Base64Std.encode(nonce)),
        )
        val body = mapOf(
            "group_id" to JsonValue.Str(gk.groupId), "epoch" to JsonValue.Int(gk.epoch), "key" to JsonValue.Str(Base64Std.encode(gk.key)),
            "device_id" to JsonValue.Str(request.deviceId), "signing_public" to JsonValue.Str(Base64Std.encode(request.signingPublic)),
        )
        val ct = app.localgatekeys.core.primitives.CryptoBox.sealGcm(secret, nonce, canon(body), canon(header) + bound)
        val sig = inviter.sign("localgatekeys|sync|enroll-reply-sig|v1|".toByteArray() + bound + canon(header) + ct)
        return Enrollment.REPLY_MAGIC + canon(header + mapOf("ct" to JsonValue.Str(Base64Std.encode(ct)), "sig" to JsonValue.Str(Base64Std.encode(sig))))
    }

    /**
     * A (the inviter) for the version-2 offer: the request must verify, then [reveals] go out before the reply (the
     * real inviter sends its one reveal), then [reply] (default: the key reply). [replies] counts asked replies.
     */
    private fun v3InviterAnswers(
        reveals: () -> List<ByteArray> = { listOf(Enrollment.revealFrame(v3InviterOffer())!!) },
        replies: java.util.concurrent.atomic.AtomicInteger = java.util.concurrent.atomic.AtomicInteger(),
        beforeReply: () -> Unit = {},
    ) {
        val a = SyncVectors.identity("A")
        lan.enrollInterims = { request ->
            Enrollment.openRequest(v3InviterOffer(), a, request) // the reveal goes out only after a request verifies
            reveals()
        }
        lan.enrollReply = { request ->
            replies.incrementAndGet()
            beforeReply()
            val inviter = v3InviterOffer()
            sealReply(inviter, a, Enrollment.openRequest(inviter, a, request), v3GroupKey())
        }
    }

    private fun pinEntry(): Map<String, JsonValue> = (CanonicalJson.parse(slots.read(Slot.PAIRED_PEER)!!) as JsonValue.Obj).fields

    @Test fun a_version_2_offer_shows_the_code_only_after_the_reveal_and_pins_the_sealed_hello() = test {
        clock.now = (v3Enroll()["now"] as JsonValue.Int).v
        val a = SyncVectors.identity("A")
        val b = SyncVectors.identity("B")
        val revealGate = AsyncGate()
        val replyGate = AsyncGate()
        lan.connectsBeforeHold = true
        lan.enrollHold = { revealGate.await() } // connected; the PC has not verified the request yet
        v3InviterAnswers(beforeReply = { replyGate.await() })
        val store = LockedStore()
        val c = coordinator(store, deps(b))
        val join = async { c.joinByQr(v3QrText()) }
        until("connected hop") { lan.enrolls == 1 && c.connecting.value == null }
        settle()
        assertNull("no code before the reveal checked out", c.verificationCode.value)
        revealGate.open()
        until("code") { c.verificationCode.value != null }
        val offer = PairingOffer.parseQr(v3QrText())
        assertEquals(Enrollment.verificationCode(offer, b, null, SyncVectors.DEVICE_NAME, v3Reveal()), c.verificationCode.value)
        replyGate.open()
        assertTrue(c.actionError.value ?: "", join.await())
        assertNull(c.verificationCode.value)
        assertEquals(v3GroupKey().groupId, store.snapshot.sync!!.groupId)
        assertArrayEquals(v3GroupKey().key, store.snapshot.sync!!.key)
        // Spec 2.5: pairing through a version-2 offer pins the sealed hello at once, in the vault entry and in memory.
        assertEquals(offer.inviterPeer, slots.pairedPeer())
        assertEquals(JsonValue.Int(3), pinEntry()["hello"])
        assertTrue(slots.pairedPeerSealed(a.deviceId))
    }

    @Test fun a_reveal_that_does_not_match_the_qr_is_refused_and_no_code_shows() = test {
        clock.now = (v3Enroll()["now"] as JsonValue.Int).v
        val replies = java.util.concurrent.atomic.AtomicInteger()
        val wrong = Enrollment.REVEAL_MAGIC + """{"reveal":"${Base64Std.encode(ByteArray(32) { 5 })}"}""".toByteArray()
        val shown = ArrayList<String?>()
        for (frames in listOf(listOf(wrong), listOf(Enrollment.REVEAL_MAGIC + "{}".toByteArray()))) {
            v3InviterAnswers(reveals = { frames }, replies = replies)
            val store = LockedStore()
            val c = coordinator(store, deps(SyncVectors.identity("B")))
            assertFalse(c.joinByQr(v3QrText()))
            assertEquals(refusedText, c.actionError.value)
            shown.add(c.verificationCode.value)
            assertEquals(0, store.commits); assertNull(slots.pairedPeer())
        }
        assertEquals(listOf<String?>(null, null), shown)
        assertEquals("the reply is never read after a bad reveal", 0, replies.get())
    }

    @Test fun a_key_reply_without_the_reveal_or_after_a_second_reveal_is_refused() = test {
        clock.now = (v3Enroll()["now"] as JsonValue.Int).v
        val reveal = Enrollment.revealFrame(v3InviterOffer())!!
        for (frames in listOf(emptyList(), listOf(reveal, reveal))) {
            v3InviterAnswers(reveals = { frames })
            val store = LockedStore()
            val c = coordinator(store, deps(SyncVectors.identity("B")))
            assertFalse(c.joinByQr(v3QrText()))
            assertEquals(refusedText, c.actionError.value)
            assertEquals(0, store.commits); assertNull(slots.pairedPeer())
            assertNull(c.verificationCode.value)
        }
    }

    @Test fun a_version_1_offer_keeps_the_old_flow_and_the_first_sealed_sync_pins() = test {
        val a = SyncVectors.identity("A")
        // The first sync fails: the pairing alone does not pin a version-1 offer's peer.
        lan.exchange = { throw LanSyncException("unreachable", "x") }
        val c = qrJoined(LockedStore())
        assertEquals(1, lan.exchanges)
        assertNull(pinEntry()["hello"])
        assertFalse(slots.pairedPeerSealed(a.deviceId))
        // The next sync (always sealed) succeeds: now the peer is pinned and the pin survives a reload of the slots.
        lan.exchange = { emptyList() }
        c.sync(Trigger.MANUAL)
        assertEquals(2, lan.exchanges)
        assertEquals(JsonValue.Int(3), pinEntry()["hello"])
        assertEquals(PairingOffer.parseQr(SyncVectors.qrText()).inviterPeer, slots.pairedPeer())
        val reloaded = SecretSlots(java.io.File(tmp.root, "secrets.bin"), ByteArray(32) { 3 }, SystemRandomSource())
        assertTrue(reloaded.pairedPeerSealed(a.deviceId))
    }

    // MARK: M-7 (the Wi-Fi-paired peer's signing key for its folder view)

    @Test fun paired_keys_name_only_the_trusted_paired_peer() = test {
        val a = SyncVectors.identity("A")
        val gk = SyncVectors.lanGroupKey()
        val state = SyncGroupState(gk.groupId, 1, gk.key, SyncVectors.identity("B"), slots.installId(), hasFolder = true)
        assertEquals(emptyMap<String, String>(), SyncCoordinator.pairedKeys(deps(), state))
        slots.setPairedPeer(PinnedPeer(a.deviceId, gk.groupId, a.signingPublicKey, a.exchangePublicKey, LanEndpoint("192.168.1.20", 48201)))
        assertEquals(mapOf(a.deviceId to Base64Std.encode(a.signingPublicKey)), SyncCoordinator.pairedKeys(deps(), state))
        // Ruling 16: a pin of another group (or with no group state) is no key.
        assertEquals(emptyMap<String, String>(), SyncCoordinator.pairedKeys(deps(), state.copy(groupId = "other")))
        assertEquals(emptyMap<String, String>(), SyncCoordinator.pairedKeys(deps(), null))
    }

    @Test fun the_folder_run_holds_the_wifi_paired_peer_to_its_signing_key() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        assertTrue(c.actionError.value ?: "", c.joinFolder("content://picked/bm", SyncVectors.PASSWORD))
        val state = store.snapshot.sync!!
        val a = SyncVectors.identity("A")
        slots.setPairedPeer(PinnedPeer(a.deviceId, state.groupId, a.signingPublicKey, a.exchangePublicKey, LanEndpoint("192.168.1.20", 48201)))
        // A's next view, signed by C: the keyring (format 1) lists no key for A and A never signed, so only the Wi-Fi
        // pairing says it is forged (desktop `_paired_keys`, audit M-7).
        val gk = GroupKey(state.groupId, state.epoch, state.key)
        val path = "LocalGateKeys Sync/devices/${a.deviceId}.lgksync"
        val (header, states) = ViewFile.decode(folder.get(path)!!, gk, a.deviceId)
        clock.now += 60
        val next = ViewFile.encode(gk, a.deviceId, header.counter + 1, states, clock, SystemRandomSource())
        folder.put(path, next)
        folder.put(FolderLayout.signatureFile(a.deviceId)!!, ViewSignature.sign(next, ViewFile.decodeHeader(next), SyncVectors.identity("C")))
        c.sync(Trigger.MANUAL)
        assertTrue(c.issues.value.toString(), c.issues.value.any { it.kind == "view-forged" })
        assertEquals(header.counter, store.snapshot.sync!!.lastSeen[a.deviceId])
        assertNull(store.snapshot.sync!!.viewSigners[a.deviceId])
    }

    // MARK: pairing failures (Wi-Fi)

    @Test fun enroll_failures_name_the_address_and_what_to_do() = test {
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        val cases = listOf(
            LanFailure.REFUSED to "LocalGateKeys on the PC is not waiting for this phone. On the PC, open Sync, choose Show QR code, and scan the new code.",
            LanFailure.UNREACHABLE to "This phone cannot reach your PC. Connect both to the same Wi-Fi (not a guest Wi-Fi), then show a new code on the PC and scan it.",
            LanFailure.TIMED_OUT to "Your PC did not answer. Make sure LocalGateKeys is open on the PC and both are on the same Wi-Fi. If Windows asks whether to allow LocalGateKeys on the network, choose Allow, then show a new code.",
            LanFailure.CLOSED_BY_PEER to "The PC stopped waiting for this phone. The code has probably expired. Show a new code on the PC and scan it again.",
        )
        for ((kind, text) in cases) {
            lan.enrollReply = { throw LanSocketException("x", kind) }
            val joined = c.joinByQr(SyncVectors.qrText())
            assertFalse(joined)
            assertEquals("$kind", text, c.actionError.value)
            assertEquals(Phase.IDLE, c.phase.value); assertNull(c.connecting.value)
        }
        assertEquals(0, store.commits); assertNull(slots.pairedPeer())
    }

    @Test fun offer_off_this_subnet_explains_the_address_when_it_fails() = test {
        val d = deps(SyncVectors.identity("B")).copy(localSubnet = { IPv4Subnet.of("192.168.60.11", "255.255.255.0") })
        val c = coordinator(LockedStore(), d)
        val offSubnet = "Your phone and PC seem to be on different networks. Connect both to the same Wi-Fi (not a guest Wi-Fi), then show a new code on the PC and scan it."
        for (kind in listOf(LanFailure.REFUSED, LanFailure.UNREACHABLE, LanFailure.TIMED_OUT, LanFailure.OTHER)) {
            lan.enrollReply = { throw LanSocketException("x", kind) }
            c.joinByQr(SyncVectors.qrText())
            assertEquals("$kind", offSubnet, c.actionError.value)
        }
        // It still dials (the address may be routed), and a close keeps its own advice.
        assertEquals(4, lan.enrolls)
        lan.enrollReply = { throw LanSocketException("x", LanFailure.CLOSED_BY_PEER) }
        c.joinByQr(SyncVectors.qrText())
        assertTrue(c.actionError.value!!.startsWith("The PC stopped waiting for this phone."))
        // On the same subnet: the plain message.
        val same = coordinator(LockedStore(), d.copy(localSubnet = { IPv4Subnet.of("192.168.1.9", "255.255.255.0") }))
        lan.enrollReply = { throw LanSocketException("x", LanFailure.REFUSED) }
        same.joinByQr(SyncVectors.qrText())
        assertEquals(
            "LocalGateKeys on the PC is not waiting for this phone. On the PC, open Sync, choose Show QR code, and scan the new code.",
            same.actionError.value,
        )
    }

    @Test fun connecting_shows_the_address_and_cancel_stops_the_join() = test {
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        lan.enrollHold = { Thread.sleep(60_000) }
        val qr = SyncVectors.qrText()
        val join = async { c.joinByQr(qr) }
        until("dial") { lan.enrolls == 1 }
        assertEquals(Phase.JOINING, c.phase.value)
        assertEquals(LanEndpoint("192.168.1.20", 48201), c.connecting.value)
        val started = System.nanoTime()
        c.cancelJoin()
        val joined = join.await()
        assertFalse(joined)
        assertTrue((System.nanoTime() - started) < 5_000_000_000L)
        assertEquals(Phase.IDLE, c.phase.value); assertNull(c.connecting.value)
        assertNull(c.actionError.value); assertEquals("Pairing was cancelled.", c.actionInfo.value)
        assertEquals(0, store.commits); assertNull(slots.pairedPeer())
    }

    @Test fun connecting_clears_once_connected_and_cancel_is_then_ignored() = test {
        inviterAnswers()
        val c = coordinator(LockedStore(), deps(SyncVectors.identity("B")))
        val gate = AsyncGate()
        lan.connectsBeforeHold = true
        lan.enrollHold = { gate.await() }
        val qr = SyncVectors.qrText()
        val join = async { c.joinByQr(qr) }
        until("held reply") { gate.waiting == 1 }
        until("connected hop") { c.connecting.value == null }
        assertEquals(Phase.JOINING, c.phase.value)
        c.cancelJoin() // no Cancel once connected: the reply is being processed
        gate.open()
        assertTrue(join.await())
    }

    @Test fun shutdown_and_wait_waits_for_a_join_in_flight() = test {
        val c = coordinator(LockedStore(), deps(SyncVectors.identity("B")))
        val gate = AsyncGate()
        lan.enrollHold = { gate.await() }
        val qr = SyncVectors.qrText()
        val join = async { c.joinByQr(qr) }
        until("held dial") { gate.waiting == 1 }
        var done = false
        val shut = async { c.shutdownAndWait(); done = true }
        settle(200)
        assertFalse("shutdownAndWait returned while the join was still in flight", done)
        gate.open()
        shut.await()
        join.await()
        assertTrue(done)
    }

    @Test fun join_by_folder_with_password() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)

        // A wrong password is refused with the desktop wording and changes nothing.
        val wrong = c.joinFolder("content://picked/bm", "wrong password here")
        assertFalse(wrong)
        assertEquals("That sync password is not right for this folder.", c.actionError.value)
        assertEquals(0, store.commits); assertNull(folderUri())

        val ok = c.joinFolder("content://picked/bm", SyncVectors.PASSWORD)
        assertTrue(c.actionError.value ?: "", ok)
        val state = store.snapshot.sync!!
        assertTrue(state.hasFolder)
        assertFalse(store.snapshot.records.isEmpty()) // A, B and C's items merged in the first run
        assertNotNull(folder.get("LocalGateKeys Sync/devices/${state.deviceId}.lgksync"))
        // The folder URI is kept in the sealed slots; the folder is used on the next sync.
        assertEquals("content://picked/bm", folderUri())
        assertTrue(c.membership.value.hasFolder); assertTrue(c.membership.value.hasFolderUri)
        assertEquals(1, autoFill.calls)
        assertEquals("This phone now syncs through the cloud folder.", c.actionInfo.value)
        val opens = folders.opened.size
        c.sync(Trigger.APP_OPEN)
        assertEquals(opens + 1, folders.opened.size)
        assertEquals("content://picked/bm", folders.opened.last())
        assertEquals(2, autoFill.calls)
    }

    @Test fun wrong_password_backs_off_after_five_attempts() = test {
        folder.put("LocalGateKeys Sync/keyring.lgkkeys", SyncVectors.data("keyring_epoch1.json"))
        val c = coordinator(LockedStore())
        // Argon2id runs only until the back-off: attempt 6 is refused without reading the folder.
        repeat(5) { c.joinFolder("content://f/1", "nope nope nope") }
        val opens = folders.opened.size
        c.joinFolder("content://f/1", SyncVectors.PASSWORD)
        assertEquals(EnglishTxt().s(R.string.sync_password_backoff), c.actionError.value)
        assertEquals(opens, folders.opened.size)
        clock.now += 30
        c.joinFolder("content://f/1", SyncVectors.PASSWORD)
        assertNull(c.actionError.value)
    }

    /** Paired over Wi-Fi, then a folder with no group is picked: the copy must not say "Create one". */
    @Test fun attach_to_an_empty_folder_says_where_to_add_one() = test {
        val x = SyncVectors.json("expected.json")
        val existing = SyncVectors.obj(x["existing_group"])
        val gid = SyncVectors.str(existing["group_id"])
        val key = SyncVectors.hex(SyncVectors.str(SyncVectors.obj(SyncVectors.obj(existing["epochs"])["1"])["group_key_hex"]))
        val me = DeviceIdentity.generate(random = SystemRandomSource())
        val store = LockedStore(StoreSnapshot(sync = SyncGroupState(gid, 1, key, me, slots.installId(), hasFolder = false)))
        val c = coordinator(store)
        c.refreshMembership()
        assertFalse(c.joinFolder("content://f/7", "anything"))
        assertEquals(SyncWording(EnglishTxt()).errorText("no-group-paired"), c.actionError.value)
        assertFalse(c.membership.value.hasFolder)
    }

    @Test fun attach_after_qr_keeps_the_pairing() = test {
        // QR-joined to the existing-group vector group (A created it; the phone holds the epoch-1 key).
        val x = SyncVectors.json("expected.json")
        val existing = SyncVectors.obj(x["existing_group"])
        val gid = SyncVectors.str(existing["group_id"])
        val key = SyncVectors.hex(SyncVectors.str(SyncVectors.obj(SyncVectors.obj(existing["epochs"])["1"])["group_key_hex"]))
        val me = DeviceIdentity.generate(random = SystemRandomSource())
        val install = slots.installId()
        val store = LockedStore(StoreSnapshot(sync = SyncGroupState(gid, 1, key, me, install, hasFolder = false)))
        val a = SyncVectors.identity("A")
        val peer = PinnedPeer(a.deviceId, gid, a.signingPublicKey, a.exchangePublicKey, LanEndpoint("192.168.1.20", 47821))
        slots.setPairedPeer(peer)
        folder.put("LocalGateKeys Sync/keyring.lgkkeys", SyncVectors.data("keyring_existing_epoch1.json"))
        clock.now = 1_790_000_000 + 1000

        val c = coordinator(store)
        c.refreshMembership()
        assertTrue(c.membership.value.joined); assertFalse(c.membership.value.hasFolder)
        val ok = c.joinFolder("content://f/7", SyncVectors.str(SyncVectors.obj(existing["attach"])["password"]))
        assertTrue(c.actionError.value ?: "", ok)
        val state = store.snapshot.sync!!
        assertTrue(state.hasFolder)
        assertEquals(me, state.identity) // attach: no new identity, no re-merge
        assertEquals(gid, state.groupId)
        assertTrue(state.members.contains(me.deviceId))
        assertEquals(peer, slots.pairedPeer()) // Wi-Fi pairing kept
        assertEquals(1, lan.exchanges) // and still synced after the attach
        // Its own file is in the folder now.
        assertNotNull(folder.get("LocalGateKeys Sync/devices/${me.deviceId}.lgksync"))
    }

    // MARK: running

    @Test fun a_host_that_closes_after_the_hello_says_it_no_longer_accepts_this_phone() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val before = c.lastSyncedAt.value
        lan.exchange = { throw LanPeerNotAnswering("peer closed the connection", closedByPeer = true) }
        c.sync(Trigger.MANUAL)
        assertEquals(listOf("not-accepted"), c.issues.value.map { it.kind })
        assertTrue(c.issues.value.first().text.startsWith("The other device closed the connection without syncing"))
        assertEquals(before, c.lastSyncedAt.value) // nothing synced: "Last synced" keeps its time
        assertNull(c.actionInfo.value) // "The first sync is running" is gone
    }

    @Test fun issues_map_to_the_desktop_wording() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        lan.exchange = { throw LanSocketException("connect failed: refused") }
        c.sync(Trigger.MANUAL)
        assertEquals(listOf("unreachable"), c.issues.value.map { it.kind })
        assertEquals(
            "A device could not be reached on this network. Check that it is on the same Wi-Fi and that LocalGateKeys is unlocked there.",
            c.issues.value.first().text,
        )
        assertEquals(SyncWording.Severity.NOTICE, c.issues.value.first().severity)
        lan.exchange = { throw LanSyncException("epoch-behind", "a1111111-0000-4000-8000-00000000000a") }
        c.sync(Trigger.MANUAL)
        assertEquals(
            "This phone has an older sync key than Device a1111111. Choose Stop syncing this phone, then pair it again.",
            c.issues.value.first().text,
        )
        lan.exchange = { throw LanSyncException("bad-message") }
        c.sync(Trigger.MANUAL)
        assertEquals(listOf("bad-reply"), c.issues.value.map { it.kind })
    }

    @Test fun no_concurrent_syncs() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val base = lan.exchanges
        lan.gated = true
        val first = async { c.sync(Trigger.APP_OPEN) }
        until("exchange held") { lan.waiting == 1 }
        assertEquals(Phase.SYNCING, c.phase.value)
        // Pull-to-refresh and an edit while the run is in flight: folded into ONE more run after it.
        val second = async { c.sync(Trigger.PULL_TO_REFRESH) }
        val third = async { c.sync(Trigger.LOCAL_EDIT) }
        settle()
        assertEquals(base + 1, lan.exchanges)
        val joinWhileBusy = c.joinByQr(SyncVectors.qrText())
        assertFalse(joinWhileBusy)
        assertEquals("Items changed while syncing; sync tries again shortly.", c.actionError.value)
        lan.release()
        first.await(); second.await(); third.await()
        assertEquals(base + 2, lan.exchanges)
        assertEquals(1, lan.maxConcurrent)
        assertEquals(Phase.IDLE, c.phase.value)
    }

    @Test fun sync_automatically_off_holds_back_the_unlock_the_return_and_edits_but_not_the_person() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val base = lan.exchanges
        autoSync = false
        c.sync(Trigger.APP_OPEN)
        c.sync(Trigger.FOREGROUND)
        c.noteLocalEdit()
        settle()
        assertEquals("nothing runs by itself", base, lan.exchanges)
        c.sync(Trigger.MANUAL)
        assertEquals(base + 1, lan.exchanges)
        c.sync(Trigger.PULL_TO_REFRESH)
        assertEquals(base + 2, lan.exchanges)
        autoSync = true // read at each trigger: no new unlock needed
        c.sync(Trigger.FOREGROUND)
        assertEquals(base + 3, lan.exchanges)
    }

    @Test fun edits_trigger_one_debounced_sync() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val base = lan.exchanges
        val runs = c.completedRuns.value
        c.noteLocalEdit(); c.noteLocalEdit(); c.noteLocalEdit()
        until("the debounced run") { c.completedRuns.value > runs }
        settle()
        assertEquals(base + 1, lan.exchanges)
        assertTrue(sleeper.slept.isNotEmpty())
        assertTrue(sleeper.slept.all { it == 2_000L })
        // The edited item is what the next run publishes.
        assertEquals(base + 1, lan.sent.size)
    }

    @Test fun failed_sync_leaves_store_untouched() = test {
        val store = LockedStore()
        val (id, wrapper) = noteRecord(3)
        val c = qrJoined(store)
        val snap = store.snapshot
        store.commit(StoreChange(snap.revision, snap.records + (id to wrapper), snap.meta, snap.sync))
        val before = store.snapshot
        val commits = store.commits
        val failures: List<Exception> = listOf(
            LanSyncException("bad-chunk"), LanSyncException("device-mismatch", "x"), LanSocketException("read timed out"),
            LanTransportException(LanTransportException.Kind.AUTHENTICATION, "bad hello"),
        )
        for (failure in failures) {
            lan.exchange = { throw failure }
            c.sync(Trigger.MANUAL)
            // Only the published vector bump is saved before the exchange (review H-1); records and group state stay.
            assertEquals(before.records, store.snapshot.records)
            assertEquals(before.sync, store.snapshot.sync)
            assertEquals(commits + 1, store.commits)
            assertFalse(c.issues.value.isEmpty())
        }
        // A folder group whose folder URI is gone: reported, store untouched.
        val s = store.snapshot
        store.commit(StoreChange(s.revision, s.records, s.meta, s.sync!!.copy(hasFolder = true)))
        val folderBefore = store.snapshot
        c.sync(Trigger.MANUAL)
        assertTrue(c.issues.value.any { it.kind == "folder-missing" })
        assertEquals(folderBefore, store.snapshot)
    }

    // MARK: vector bumps are saved before they are sent (mobile sync review H-1)

    /** A joined phone holding item X, synced once, then edited; returns X's id and the edit's state the host kept. */
    private suspend fun CoroutineScope.editedAndInterrupted(store: LockedStore): Triple<SyncCoordinator, String, ItemState> {
        val c = qrJoined(store)
        val (id, first) = noteRecord(7, title = "First")
        var s = store.snapshot
        store.commit(StoreChange(s.revision, s.records + (id to first), s.meta, s.sync))
        lan.exchange = { emptyList() }
        c.sync(Trigger.MANUAL)
        assertNotNull(store.snapshot.meta[id])
        // Edit X, then a run whose exchange reaches the host (it keeps the states) but whose reply is lost.
        val (_, second) = noteRecord(7, title = "Second")
        s = store.snapshot
        store.commit(StoreChange(s.revision, s.records + (id to second), s.meta, s.sync))
        var held: ItemState? = null
        lan.exchange = { sent ->
            held = sent.first { it.itemId == id }
            throw LanSocketException("read timed out")
        }
        c.sync(Trigger.MANUAL)
        assertTrue(c.issues.value.isNotEmpty())
        return Triple(c, id, held!!)
    }

    @Test fun a_delete_after_an_interrupted_exchange_is_not_undone() = test {
        val store = LockedStore()
        val (c, id, held) = editedAndInterrupted(store)
        // The published bump is on disk although the run failed.
        assertEquals(held.vv, store.snapshot.meta[id]!!.vv)
        // Delete X, then sync with the host answering the edit it kept.
        val s = store.snapshot
        store.commit(StoreChange(s.revision, s.records - id, s.meta, s.sync))
        var tomb: ItemState? = null
        lan.exchange = { sent ->
            tomb = sent.first { it.itemId == id }
            listOf(held)
        }
        c.sync(Trigger.MANUAL)
        val sentTomb = tomb!!
        assertTrue(sentTomb.deleted)
        val phone = SyncVectors.identity("B").deviceId
        assertTrue("the delete's vector is newer than the edit the host kept", sentTomb.vv.getValue(phone) > held.vv.getValue(phone))
        assertNull("the deleted item does not come back", store.snapshot.records[id])
        assertTrue(store.snapshot.meta[id]!!.deleted)
    }

    @Test fun an_edit_after_an_interrupted_exchange_makes_no_conflict_copy() = test {
        val store = LockedStore()
        val (c, id, held) = editedAndInterrupted(store)
        val (_, third) = noteRecord(7, title = "Third")
        val s = store.snapshot
        store.commit(StoreChange(s.revision, s.records + (id to third), s.meta, s.sync))
        var edit: ItemState? = null
        lan.exchange = { sent ->
            edit = sent.first { it.itemId == id }
            listOf(held)
        }
        c.sync(Trigger.MANUAL)
        val phone = SyncVectors.identity("B").deviceId
        assertTrue(edit!!.vv.getValue(phone) > held.vv.getValue(phone))
        assertEquals("no (sync conflict) copy", setOf(id), store.snapshot.records.keys)
        assertEquals(third, store.snapshot.records[id])
    }

    @Test fun a_lost_save_of_the_view_sends_nothing() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val (id, wrapper) = noteRecord(8)
        val s = store.snapshot
        store.commit(StoreChange(s.revision, s.records + (id to wrapper), s.meta, s.sync))
        val base = lan.exchanges
        val before = store.snapshot
        // A local save lands between the run's read and its view save: the base revision no longer matches.
        assertNull(saveLocalView(object : ItemStore {
            override fun load(): StoreSnapshot = store.load()
            override fun commit(change: StoreChange) = throw IllegalStateException("stale")
        }, before, before.sync!!.deviceId, clock.now))
        // Through the coordinator: a store that refuses every commit ends the run with busy before any exchange.
        val refusing = object : ItemStore {
            override fun load(): StoreSnapshot = store.load()
            override fun commit(change: StoreChange) = throw IllegalStateException("stale")
        }
        val report = SyncCoordinator.lanRun(refusing, deps(), slots.installId(), slots.pairedPeer()!!)
        assertEquals(listOf("busy"), report.issues.map { it.kind })
        assertEquals(base, lan.exchanges)
        assertEquals(before, store.snapshot)
        c.shutdown()
    }

    @Test fun lan_refuses_a_non_lan_peer_address() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val p = slots.pairedPeer()!!
        // A stored peer can only hold a validated LAN endpoint; a forged one is refused before any connect.
        slots.write(
            Slot.PAIRED_PEER,
            ("""{"device_id":"${p.deviceId}","endpoint":{"host":"8.8.8.8","port":443},"exchange_public":"${Base64Std.encode(p.exchangePublic)}",""" +
                """"group_id":"${p.groupId}","signing_public":"${Base64Std.encode(p.signingPublic)}"}""").toByteArray(),
        )
        val base = lan.exchanges
        c.sync(Trigger.MANUAL)
        assertEquals(base, lan.exchanges)
        assertFalse(c.issues.value.isEmpty())
    }

    @Test fun choose_the_folder_again_stores_the_uri_without_joining() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        assertTrue(c.joinFolder("content://f/1", SyncVectors.PASSWORD))
        val member = store.snapshot.sync!!
        slots.delete(Slot.FOLDER_URI) // e.g. the slot write after the join failed
        c.refreshMembership(); assertFalse(c.membership.value.hasFolderUri)

        // A folder holding another group is refused and the URI is not stored.
        val other = MemoryFolder()
        other.put("LocalGateKeys Sync/keyring.lgkkeys", SyncVectors.data("keyring_existing_epoch1.json"))
        val c2 = coordinator(store, deps().copy(folders = FakeFolders(other)))
        assertFalse(c2.joinFolder("content://f/9", ""))
        assertEquals(
            "That folder holds a different sync group. Choose another folder, or the folder your other device added to this group.",
            c2.actionError.value,
        )
        assertNull(folderUri())

        val ok = c.joinFolder("content://f/2", "")
        assertTrue(c.actionError.value ?: "", ok)
        assertEquals("content://f/2", folderUri())
        assertEquals(member.identity, store.snapshot.sync?.identity) // no new join
        assertTrue(c.membership.value.hasFolderUri)
    }

    @Test fun choosing_the_folder_again_is_not_subject_to_the_password_backoff() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        repeat(5) { c.joinFolder("content://f/1", "nope nope nope") }
        // The vault joins the group (another coordinator over the same store), then the folder URI is lost.
        assertTrue(coordinator(store).joinFolder("content://f/1", SyncVectors.PASSWORD))
        slots.delete(Slot.FOLDER_URI)
        // Re-picking checks no password, so the 30 s back-off does not apply.
        val ok = c.joinFolder("content://f/3", "")
        assertTrue(c.actionError.value ?: "", ok)
        assertEquals("content://f/3", folderUri())
    }

    @Test fun failed_folder_reads_never_commit() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        // A bad password: refused, nothing committed.
        assertFalse(c.joinFolder("content://f/1", "not the sync password"))
        assertEquals(0, store.commits)
        assertTrue(c.joinFolder("content://f/1", SyncVectors.PASSWORD))
        c.sync(Trigger.MANUAL); c.sync(Trigger.MANUAL) // settle
        val a = SyncVectors.identity("A").deviceId

        // A corrupt device file: reported, skipped, no commit.
        var commits = store.commits
        val goodA = folder.get("LocalGateKeys Sync/devices/$a.lgksync")!!
        folder.put("LocalGateKeys Sync/devices/$a.lgksync", goodA.copyOf(40) + ByteArray(64) { 0x41 })
        c.sync(Trigger.MANUAL)
        assertTrue(c.issues.value.any { it.kind == "corrupt" })
        assertEquals(commits, store.commits)
        folder.put("LocalGateKeys Sync/devices/$a.lgksync", goodA)

        // A tampered key file: sync stops, no commit.
        commits = store.commits
        val ring = folder.get("LocalGateKeys Sync/keyring.lgkkeys")!!.copyOf()
        val snapshot = store.snapshot
        val i = ring.indexOf('"'.code.toByte())
        ring[i + 30] = (ring[i + 30].toInt() xor 0x01).toByte()
        folder.put("LocalGateKeys Sync/keyring.lgkkeys", ring)
        c.sync(Trigger.MANUAL)
        // Tampered or damaged: either sync stops, or the trusted copy is put back; the store is untouched.
        assertTrue(
            "${c.issues.value.map { it.kind }}",
            c.issues.value.any { it.kind in setOf("tampered", "keyring-corrupt", "keyring-restored") },
        )
        assertEquals(commits, store.commits)
        assertEquals(snapshot, store.snapshot)
    }

    @Test fun edit_during_a_failed_join_syncs_afterwards() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val base = lan.exchanges
        lan.enrollReply = { throw LanSocketException("x") }
        // Hold the join (already joined, so it fails at once) while an edit sync asks to run.
        val join = async { c.joinByQr("lgk-pair:x") }
        c.sync(Trigger.LOCAL_EDIT) // may run before or during the join; either way it must not be lost
        join.await()
        until("the edit's sync") { lan.exchanges >= base + 1 }
    }

    @Test fun nothing_commits_after_lock() = test {
        val store = LockedStore()
        val (id, wrapper) = noteRecord(9)
        val c = qrJoined(store)
        val a = SyncVectors.identity("A")
        lan.exchange = { peerStates(mapOf(id to wrapper), a.deviceId, 1_790_000_030) }
        lan.gated = true
        val run = async { c.sync(Trigger.MANUAL) }
        until("exchange held") { lan.waiting == 1 }
        val commits = store.commits
        c.shutdown() // the vault locks mid-run
        c.noteLocalEdit()
        lan.release()
        run.await()
        assertEquals(commits, store.commits)
        assertNull(store.snapshot.records[id])
        c.sync(Trigger.MANUAL)
        assertEquals(commits, store.commits)
    }

    @Test fun lock_mid_run_stops_reads_identity_refresh_and_commits() = test {
        val store = LockedStore()
        val (id, wrapper) = noteRecord(9)
        val c = qrJoined(store)
        val a = SyncVectors.identity("A")
        lan.exchange = { peerStates(mapOf(id to wrapper), a.deviceId, 1_790_000_030) }
        lan.gated = true
        val run = async { c.sync(Trigger.MANUAL) }
        until("exchange held") { lan.waiting == 1 }
        val loads = store.loads
        val commits = store.commits
        val refreshes = autoFill.calls
        c.shutdown() // the vault locks while the exchange is in flight
        lan.release()
        run.await()
        settle()
        assertEquals("no store read after lock", loads, store.loads)
        assertEquals("no identity refresh after lock", refreshes, autoFill.calls)
        assertEquals("no commit after lock", commits, store.commits)
        try {
            c.store.load()
            fail("the gated store refuses reads after lock")
        } catch (e: SyncActionException) {
            assertEquals("locked", e.reason)
        }
        assertEquals(loads, store.loads)
    }

    /**
     * Android extra (Review Focus 1): the phone locks while a folder run is half way through its reads. The run
     * stops without writing: no store commit, no own file in the folder, no slot written; counters never roll back.
     */
    @Test fun lock_during_sync_writes_nothing() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        assertTrue(c.joinFolder("content://f/1", SyncVectors.PASSWORD))
        // A local edit, so the next run would commit its sync meta and rewrite this phone's file.
        val (id, wrapper) = noteRecord(5, title = "Late")
        val edited = store.snapshot
        store.commit(StoreChange(edited.revision, edited.records + (id to wrapper), edited.meta, edited.sync))
        val counters = VaultCounterStore(slots)
        counters.persistHelloCounter(41)
        counters.setLastAcceptedCounter(7, "peer")
        val commits = store.commits
        val before = store.snapshot
        val folderBefore = folder.snapshot()
        val slotsBefore = Slot.entries.associateWith { slots.read(it)?.toList() }
        val reached = java.util.concurrent.CountDownLatch(1)
        val resume = java.util.concurrent.CountDownLatch(1)
        folder.onRead = { path ->
            if (path.endsWith(".lgksync") && reached.count > 0L) {
                reached.countDown()
                resume.await()
            }
        }
        val run = async { c.sync(Trigger.MANUAL) }
        until("folder read in flight") { reached.count == 0L }
        // What AppLockModel.lock does: the coordinator's gate, then the vault's write gates (Ruling 11).
        c.shutdown()
        slots.beginClose()
        resume.countDown()
        run.await()
        settle()
        assertEquals("no commit after lock", commits, store.commits)
        assertEquals(before, store.snapshot)
        assertNull("the edit got no sync meta", store.snapshot.meta[id])
        assertEquals("nothing written to the folder", folderBefore, folder.snapshot())
        assertEquals(Phase.IDLE, c.phase.value)
        // A fresh slots view of the same file: nothing changed, the hello counter did not roll back.
        val reopened = SecretSlots(java.io.File(tmp.root, "secrets.bin"), ByteArray(32) { 3 }, SystemRandomSource())
        assertEquals(slotsBefore, Slot.entries.associateWith { reopened.read(it)?.toList() })
        assertEquals(41L, VaultCounterStore(reopened).persistedHelloCounter())
        assertEquals(7L, VaultCounterStore(reopened).lastAcceptedCounter("peer"))
    }

    @Test fun leave_and_reset() = test {
        val store = LockedStore()
        val (id, wrapper) = noteRecord(4)
        lan.exchange = { emptyList() }
        val c = qrJoined(store)
        val snap = store.snapshot
        store.commit(StoreChange(snap.revision, snap.records + (id to wrapper), snap.meta, snap.sync))
        c.sync(Trigger.MANUAL) // gives the item sync meta
        assertFalse(store.snapshot.meta.isEmpty())
        slots.write(Slot.FOLDER_URI, "content://f/1".toByteArray())

        c.leave()
        assertNull(store.snapshot.sync); assertEquals(wrapper, store.snapshot.records[id])
        assertFalse(store.snapshot.meta.isEmpty()) // leave keeps the sync history
        assertNull(slots.pairedPeer()); assertNull(folderUri())
        assertEquals("This phone left sync. Remove it on one of your other devices.", c.actionInfo.value)
        assertFalse(c.membership.value.joined)

        c.reset()
        assertTrue(store.snapshot.meta.isEmpty()); assertEquals(wrapper, store.snapshot.records[id])
        assertEquals("Sync was reset on this phone.", c.actionInfo.value)
        c.reset()
        assertEquals("There was nothing to reset.", c.actionInfo.value)
        assertEquals("This cannot be undone. Reset sync on this phone now?", EnglishTxt().s(SyncWording.RESET_TEXT_2))
    }

    /** Map rule: the hello counter is this device's own monotonic counter (kept); peer counters go with the pairing. */
    @Test fun leave_and_reset_keep_the_hello_counter_and_drop_peer_counters() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val counters = VaultCounterStore(slots)
        counters.persistHelloCounter(1234)
        counters.setLastAcceptedCounter(99, "a1111111-0000-4000-8000-00000000000a")
        c.leave()
        assertEquals(1234L, counters.persistedHelloCounter())
        assertNull(slots.read(Slot.PEER_COUNTERS))
        assertEquals(0L, counters.lastAcceptedCounter("a1111111-0000-4000-8000-00000000000a"))
        counters.setLastAcceptedCounter(5, "x")
        c.reset()
        assertEquals(1234L, counters.persistedHelloCounter())
        assertNull(slots.read(Slot.PEER_COUNTERS))
        assertNotNull(slots.read(Slot.INSTALL_ID))
    }

    // MARK: keeping the device id on rejoin (design 2026-11-17 keep-device-id-on-rejoin)

    private val rejoinText = "The other device could not pair this device under its earlier name. Show a new code there and scan it again."

    private fun vectorGroupId(): String = PairingOffer.parseQr(SyncVectors.qrText()).groupId

    @Test fun leave_keeps_the_identity_and_pairing_the_same_group_again_reuses_it_with_its_counters() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val b = SyncVectors.identity("B")
        // Counters peers check: they must continue after the rejoin, never restart lower.
        val snap = store.snapshot
        store.commit(StoreChange(snap.revision, snap.records, snap.meta, snap.sync!!.copy(ownCounter = 41, generationOffset = 7)))
        c.leave()
        assertNull(store.snapshot.sync)
        val kept = slots.keptIdentity()!!
        assertEquals(b, kept.identity)
        assertEquals(vectorGroupId(), kept.groupId)
        assertEquals(41L, kept.ownCounter); assertEquals(7L, kept.generationOffset)

        // The same group again: the kept identity is used, not a new one.
        var asked: String? = null
        val offer = PairingOffer.parseQr(SyncVectors.qrText())
        val reply = SyncVectors.data("lan/enroll_reply_no_endpoint.bin")
        lan.enrollReply = { r -> asked = Enrollment.openRequest(offer, SyncVectors.identity("A"), r).deviceId; reply }
        val again = coordinator(store, deps(SyncVectors.identity("C")))
        assertTrue(again.actionError.value ?: "", again.joinByQr(SyncVectors.qrText()))
        assertEquals(b.deviceId, asked)
        val state = store.snapshot.sync!!
        assertEquals(b, state.identity)
        assertTrue(state.ownCounter >= 41); assertEquals(7L, state.generationOffset)
        assertNull("a join that used it drops it: it is the live identity again", slots.keptIdentity())
    }

    @Test fun reset_drops_the_kept_identity_and_another_group_leaves_it_alone() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        c.leave()
        assertNotNull(slots.keptIdentity())
        c.reset()
        assertNull(slots.keptIdentity())

        // Kept for another group: this pairing gets a new identity and the kept one stays.
        val other = app.localgatekeys.core.sync.KeptIdentity("7c1d8e4f-0000-4000-8000-000000000001", SyncVectors.identity("C"), 3, 0)
        slots.setKeptIdentity(other)
        val again = qrJoined(LockedStore())
        assertEquals(SyncVectors.identity("B").deviceId, again.membership.value.deviceId)
        assertEquals(other.deviceId, slots.keptIdentity()?.deviceId)
    }

    @Test fun the_plain_refusal_of_the_kept_id_drops_it_and_says_to_scan_a_new_code() = test {
        // A host on a released build refuses every known id with the plain refusal.
        val c = SyncVectors.identity("C")
        val requests = ArrayList<String>()
        val offer = PairingOffer.parseQr(SyncVectors.qrText())
        fun answer(reason: String) {
            lan.enrollReply = { r ->
                requests.add(Enrollment.openRequest(offer, SyncVectors.identity("A"), r).deviceId)
                Enrollment.REFUSED_MAGIC + """{"reason":"$reason"}""".toByteArray()
            }
        }
        val store = LockedStore()
        val coord = coordinator(store, deps(SyncVectors.identity("B")))
        slots.setKeptIdentity(app.localgatekeys.core.sync.KeptIdentity(offer.groupId, c, 5, 0))
        // Declined, full and update-needed are not that refusal: the kept identity stays.
        for (reason in listOf("declined", "full", "update-needed", "used-or-expired")) {
            answer(reason)
            assertFalse(coord.joinByQr(SyncVectors.qrText()))
            assertNotEquals(rejoinText, coord.actionError.value)
            assertEquals(c.deviceId, slots.keptIdentity()?.deviceId)
        }
        answer("refused")
        assertFalse(coord.joinByQr(SyncVectors.qrText()))
        assertEquals(rejoinText, coord.actionError.value)
        assertNull(slots.keptIdentity())
        assertTrue(requests.all { it == c.deviceId })
        // The next pairing uses a new identity, as before.
        inviterAnswers()
        assertTrue(coord.actionError.value ?: "", coord.joinByQr(SyncVectors.qrText()))
        assertEquals(SyncVectors.identity("B").deviceId, store.snapshot.sync!!.deviceId)
    }

    @Test fun leave_then_join_the_same_folder_again_keeps_one_member_entry_and_the_id() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        assertTrue(c.actionError.value ?: "", c.joinFolder("content://picked/bm", SyncVectors.PASSWORD))
        val first = store.snapshot.sync!!
        fun members(): List<String> = (SyncVectors.obj(Keyring.parse(folder.get(FolderLayout.KEYRING_PATH)!!))["members"] as JsonValue.Arr)
            .items.map { SyncVectors.str(SyncVectors.obj(it)["device_id"]) }
        val members = members()
        assertEquals(1, members.count { it == first.deviceId })
        c.leave()
        assertEquals(first.deviceId, slots.keptIdentity()!!.deviceId)
        assertTrue(c.actionError.value ?: "", c.joinFolder("content://picked/bm", SyncVectors.PASSWORD))
        val again = store.snapshot.sync!!
        assertEquals(first.deviceId, again.deviceId)
        assertTrue("the own file's counter continues", again.ownCounter >= first.ownCounter && first.ownCounter > 0)
        assertEquals(members, members())
        assertNull(slots.keptIdentity())
        assertTrue(c.issues.value.toString(), c.issues.value.none { it.kind in setOf("rollback", "own-file-rewritten", "suspicious-rewrite") })
    }

    @Test fun a_backup_or_export_after_leave_holds_nothing_of_the_kept_identity() = test {
        val store = LockedStore()
        val (id, wrapper) = noteRecord(4)
        lan.exchange = { emptyList() }
        val c = qrJoined(store)
        val snap = store.snapshot
        store.commit(StoreChange(snap.revision, snap.records + (id to wrapper), snap.meta, snap.sync))
        c.sync(Trigger.MANUAL)
        c.leave()
        val kept = slots.keptIdentity()!!
        // Backups and exports read the vault's store only: it holds no group state and no key of the kept identity.
        val after = store.snapshot
        assertNull(after.sync)
        val secrets = listOf(kept.identity.signingPrivateKey, kept.identity.exchangePrivateKey).map { Base64Std.encode(it) }
        val stored = (after.records.values.map { CanonicalJson.encode(it, Dialect.UTF8).toString(Charsets.UTF_8) } + after.meta.toString())
        for (secret in secrets) assertTrue(stored.none { it.contains(secret) })
        val backup = app.localgatekeys.core.backup.PhoneBackupFormat.read(
            app.localgatekeys.android.backup.BackupExporter(
                store, clock, SystemRandomSource(), "1.0.0", installId = { slots.installId() },
                kdf = mapOf("time_cost" to 1, "memory_cost_kib" to 8192, "parallelism" to 1),
            ).export("correct horse battery staple 42"),
            "correct horse battery staple 42",
        )
        assertNotEquals("a backup after Leave is written under the install's id, not the kept one", kept.deviceId, backup.deviceId)
    }

    @Test fun failures_never_escape_to_the_caller() = test {
        // A store that cannot be read: sync reports local-data, actions report through actionError.
        val broken = object : ItemStore {
            override fun load(): StoreSnapshot = throw IllegalStateException("disk gone")
            override fun commit(change: StoreChange) = throw IllegalStateException("disk gone")
        }
        val c = coordinator(broken)
        c.sync(Trigger.PULL_TO_REFRESH)
        assertEquals(listOf("local-data"), c.issues.value.map { it.kind })
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        assertEquals(EnglishTxt().s(R.string.sync_sync_could_not_finish_that), c.actionError.value)
        c.leave()
        assertEquals(EnglishTxt().s(R.string.sync_sync_could_not_finish_that), c.actionError.value)
        assertEquals(Phase.IDLE, c.phase.value)
    }

    @Test fun to_string_shows_no_secrets() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val key = store.snapshot.sync!!.key
        val hexKey = key.joinToString("") { "%02x".format(it) }
        val b64Key = Base64Std.encode(key)
        val texts = listOf(c.toString(), c.deps.toString(), c.store.toString(), c.membership.value.toString(), c.gate.toString())
        for (t in texts) {
            assertFalse(t, t.contains(hexKey)); assertFalse(t, t.contains(b64Key))
            assertFalse(t, t.contains("[B@")) // no raw byte arrays
        }
        val e = EnrollConnectException(LanFailure.REFUSED, LanEndpoint("192.168.1.20", 1), null)
        assertEquals("EnrollConnectException(failure=REFUSED, endpoint=192.168.1.20:1, offSubnet=null)", e.toString())
        assertSame(store, (c.store as GatedStore).base)
    }

    // MARK: fix round 1

    /** Review 1: the caller stops waiting mid-join; the join still finishes with all its bookkeeping, and blocks other actions. */
    @Test fun caller_cancelled_mid_join_still_finishes_the_join() = test {
        inviterAnswers()
        lan.exchange = { emptyList() }
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        val gate = AsyncGate()
        lan.enrollHold = { gate.await() }
        val qr = SyncVectors.qrText()
        val caller = launch { c.joinByQr(qr) }
        until("held dial") { gate.waiting == 1 }
        try {
            caller.cancel(); caller.join()
            assertEquals("the join keeps running", Phase.JOINING, c.phase.value)
            c.leave()
            assertEquals("Items changed while syncing; sync tries again shortly.", c.actionError.value)
            assertFalse(c.joinFolder("content://f/1", "pw"))
            assertFalse(c.joinByQr(qr))
            assertEquals(1, lan.enrolls)
        } finally {
            gate.open() // a failure never leaves the dial blocked
        }
        until("join and first sync") { c.completedRuns.value >= 1 && c.phase.value == Phase.IDLE }
        assertNotNull(store.snapshot.sync)
        assertTrue(c.membership.value.joined)
        assertEquals(slots.pairedPeer(), c.membership.value.peer)
        assertNull(c.actionInfo.value) // gone once the first sync went through
        assertEquals("the first sync ran", 1, lan.exchanges)
        // Free again.
        c.leave()
        assertEquals("This phone left sync. Remove it on one of your other devices.", c.actionInfo.value)
    }

    /** Review 1: the same for leave/reset and folder joins: a cancelled caller never skips the bookkeeping. */
    @Test fun caller_cancelled_mid_folder_join_still_reports() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        val reached = java.util.concurrent.CountDownLatch(1)
        val resume = java.util.concurrent.CountDownLatch(1)
        folder.onRead = { if (reached.count > 0L) { reached.countDown(); resume.await() } }
        val caller = launch { c.joinFolder("content://f/1", SyncVectors.PASSWORD) }
        until("folder read") { reached.count == 0L }
        try {
            caller.cancel(); caller.join()
            assertEquals(Phase.JOINING, c.phase.value)
        } finally {
            resume.countDown()
        }
        until("join finished") { c.actionInfo.value != null || c.actionError.value != null }
        assertEquals("This phone now syncs through the cloud folder.", c.actionInfo.value)
        assertTrue(c.membership.value.hasFolder)
        assertEquals("content://f/1", folderUri())
    }

    /** Ruling 16 (a): a lock before the pin pins nothing. */
    @Test fun lock_before_the_pin_pins_nothing() = test {
        inviterAnswers()
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        slots.installId() // exists already, so the join reads it and writes nothing else before the pin
        c.refreshMembership()
        // The spy: every slot write (the pin, or a pin and its rollback) replaces secrets.bin with new bytes (fresh nonce).
        val file = java.io.File(tmp.root, "secrets.bin")
        val before = file.readBytes()
        val answer = lan.enrollReply
        lan.enrollReply = { r -> answer(r).also { c.gate.close() } }
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        assertTrue("no slot write at all: the pin was never attempted", before.contentEquals(file.readBytes()))
        assertNull(slots.pairedPeer())
        assertEquals(0, store.commits)
    }

    /**
     * Review round 2, 1: a membership refresh that loaded "not joined" just before a QR join finishes after the join has
     * pinned and committed. Its cleanup re-reads the state under the pin lock, so the fresh pin survives, and its late
     * result never replaces the newer membership.
     */
    @Test fun a_late_refresh_never_drops_a_fresh_pin() = test {
        inviterAnswers()
        lan.exchange = { emptyList() }
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        c.refreshMembership()
        val held = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        var armed = true
        store.onLoad = {
            if (armed && Thread.currentThread().stackTrace.any { "${it.className}.${it.methodName}".contains("refreshMembership") }) {
                armed = false
                held.countDown()
                release.await()
            }
        }
        val late = async { c.refreshMembership() }
        until("refresh holding its load") { held.count == 0L }
        try {
            assertTrue(c.actionError.value ?: "", c.joinByQr(SyncVectors.qrText()))
        } finally {
            release.countDown()
        }
        late.await()
        store.onLoad = null
        val peer = slots.pairedPeer()
        assertNotNull("the fresh pin survives", peer)
        assertTrue(c.membership.value.joined)
        assertEquals(peer, c.membership.value.peer)
    }

    /** Review round 2, 2: after a folder join committed, an unreadable store only skips the LAN step; success is reported. */
    @Test fun a_read_failure_after_the_folder_join_still_reports_success() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        c.refreshMembership()
        var thrown = false
        store.onLoad = {
            val stack = Thread.currentThread().stackTrace
            if (!thrown && store.commits > 0 && stack.any { "${it.className}.${it.methodName}".contains("joinFolderWork") } &&
                stack.none { it.className.contains("FolderSync") }
            ) {
                thrown = true
                throw IllegalStateException("disk hiccup")
            }
        }
        val runs = c.completedRuns.value
        assertTrue(c.actionError.value ?: "", c.joinFolder("content://f/1", SyncVectors.PASSWORD))
        store.onLoad = null
        assertTrue("the post-join read failed once", thrown)
        assertEquals("This phone now syncs through the cloud folder.", c.actionInfo.value)
        assertNull(c.actionError.value)
        assertTrue("the list reloads", c.completedRuns.value > runs)
        assertTrue(store.snapshot.sync!!.hasFolder)
    }

    /**
     * Ruling 16 (b): the lock lands between the pin and the commit and the cleanup cannot delete the pin (slots shut).
     * After the next unlock the leftover peer is not trusted, is removed, and a new QR join works without peer-mismatch.
     */
    @Test fun lock_between_pin_and_commit_leaves_no_trusted_peer() = test {
        inviterAnswers()
        lan.exchange = { emptyList() }
        val store = LockedStore()
        val c = coordinator(store, deps(SyncVectors.identity("B")))
        c.refreshMembership()
        val first = slots
        var armed = true
        store.onLoad = {
            if (armed && first.read(Slot.PAIRED_PEER) != null) {
                armed = false
                c.gate.close() // the lock: coordinator gate, then the vault's slots
                first.beginClose()
            }
        }
        assertFalse(c.joinByQr(SyncVectors.qrText()))
        store.onLoad = null
        assertNull(store.snapshot.sync)
        assertEquals(0, store.commits)
        // Re-unlock: new slots over the same file still hold the leftover pin.
        slots = SecretSlots(java.io.File(tmp.root, "secrets.bin"), ByteArray(32) { 3 }, SystemRandomSource())
        assertNotNull("the leftover pin is on disk", slots.pairedPeer())
        val again = coordinator(store, deps(SyncVectors.identity("B")))
        again.refreshMembership()
        assertFalse(again.membership.value.joined)
        assertNull(again.membership.value.peer)
        assertNull("removed at the next opportunity", slots.pairedPeer())
        assertTrue(again.actionError.value ?: "", again.joinByQr(SyncVectors.qrText()))
        assertTrue(again.membership.value.joined)
        assertTrue(again.issues.value.none { it.kind == "peer-mismatch" })
        assertEquals(1, lan.exchanges)
    }

    @Test fun a_peer_of_another_group_is_never_used() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val p = slots.pairedPeer()!!
        slots.setPairedPeer(PinnedPeer(p.deviceId, "other-group", p.signingPublic, p.exchangePublic, p.endpoint))
        val base = lan.exchanges
        c.sync(Trigger.MANUAL)
        assertEquals("no exchange with a peer of another group", base, lan.exchanges)
        assertNull(c.membership.value.peer)
        assertTrue(c.issues.value.none { it.kind == "peer-mismatch" })
    }

    /** Review minor 3: the same lock over a real LocalStore: its own write gate (Ruling 11) refuses the run's commit. */
    @Test fun lock_during_sync_writes_nothing_over_a_local_store() = test {
        seedEpoch1Folder()
        val dir = tmp.newFolder("Vault")
        val key = ByteArray(32) { 11 }
        val local = app.localgatekeys.android.vault.LocalStore.open(dir, key, SystemRandomSource(), null)
        val c = coordinator(local)
        assertTrue(c.actionError.value ?: "", c.joinFolder("content://f/1", SyncVectors.PASSWORD))
        val (id, wrapper) = noteRecord(6, title = "Edit")
        val edited = local.load()
        local.commit(StoreChange(edited.revision, edited.records + (id to wrapper), edited.meta, edited.sync))
        val revision = app.localgatekeys.android.vault.LocalStore.committedRevision(dir)
        val folderBefore = folder.snapshot()
        val reached = java.util.concurrent.CountDownLatch(1)
        val resume = java.util.concurrent.CountDownLatch(1)
        folder.onRead = { path ->
            if (path.endsWith(".lgksync") && reached.count > 0L) { reached.countDown(); resume.await() }
        }
        val run = async { c.sync(Trigger.MANUAL) }
        until("folder read in flight") { reached.count == 0L }
        // Only the vault's own gates close here (UnlockedVault.beginClose): the store refuses the commit by itself.
        local.beginClose()
        slots.beginClose()
        resume.countDown()
        run.await()
        assertEquals("no commit after lock", revision, app.localgatekeys.android.vault.LocalStore.committedRevision(dir))
        assertEquals("nothing written to the folder", folderBefore, folder.snapshot())
        assertEquals(Phase.IDLE, c.phase.value)
        c.shutdown()
        local.close()
        val reopened = app.localgatekeys.android.vault.LocalStore.open(dir, key, SystemRandomSource(), null)
        assertNull("the edit got no sync meta", reopened.load().meta[id])
        reopened.close()
    }

    /** Review minor 4: calls from other threads hop to the coordinator's thread: still one run at a time, one folded re-run. */
    @Test fun calls_from_any_thread_are_confined() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val base = lan.exchanges
        lan.gated = true
        val first = async(Dispatchers.Default) { c.sync(Trigger.MANUAL) }
        until("exchange held") { lan.waiting == 1 }
        val more = (1..8).map { async(Dispatchers.Default) { c.sync(Trigger.PULL_TO_REFRESH) } }
        val busyJoin = async(Dispatchers.Default) { c.joinByQr(SyncVectors.qrText()) }
        settle()
        lan.release()
        first.await(); more.awaitAll()
        assertFalse(busyJoin.await())
        assertEquals(1, lan.maxConcurrent)
        assertEquals(base + 2, lan.exchanges)
        assertEquals(Phase.IDLE, c.phase.value)
    }

    // MARK: Find again (plan 2026-10-29-sync-ip-change, section 4)

    @Test fun find_again_with_the_paired_pcs_qr_updates_only_the_address() = test {
        lan.exchange = { emptyList() }
        val store = LockedStore()
        val c = qrJoined(store)
        val pinned = slots.pairedPeer()!!
        val old = pinned.copy(endpoint = LanEndpoint("192.168.77.9", 48201))
        slots.setPairedPeer(old)
        val before = store.snapshot.sync
        val enrolls = lan.enrolls
        assertTrue(c.actionError.value ?: "", c.findAgain(SyncVectors.qrText()))
        val now = slots.pairedPeer()!!
        assertEquals(pinned.endpoint, now.endpoint)
        assertEquals(old.copy(endpoint = pinned.endpoint), now) // keys, device and group unchanged
        assertEquals(enrolls, lan.enrolls) // no re-pairing
        assertEquals(before?.groupId, store.snapshot.sync?.groupId)
        assertEquals(before?.deviceId, store.snapshot.sync?.deviceId)
        assertEquals(SyncWording(EnglishTxt()).foundAgainText(pinned.endpoint!!), c.actionInfo.value)
        assertEquals(Phase.IDLE, c.phase.value)
    }

    @Test fun find_again_refuses_another_devices_qr_and_keeps_the_pin() = test {
        lan.exchange = { emptyList() }
        val store = LockedStore()
        val c = qrJoined(store)
        val other = SyncVectors.identity("C")
        val pinned = slots.pairedPeer()!!
        // Same device id and group, different keys: still another device.
        val wrongKeys = pinned.copy(
            signingPublic = other.signingPublicKey, exchangePublic = other.exchangePublicKey,
            endpoint = LanEndpoint("192.168.77.9", 48201),
        )
        slots.setPairedPeer(wrongKeys)
        assertFalse(c.findAgain(SyncVectors.qrText()))
        assertEquals(wrongKeys, slots.pairedPeer())
        assertEquals(SyncWording(EnglishTxt()).errorText("find-again-mismatch"), c.actionError.value)
        assertFalse(c.findAgain("not a code"))
        assertEquals(SyncWording(EnglishTxt()).errorText("bad-offer"), c.actionError.value)
        assertEquals(wrongKeys, slots.pairedPeer())
        assertEquals(Phase.IDLE, c.phase.value)
    }

    @Test fun address_from_offer_checks_every_key() {
        val offer = PairingOffer.parseQr(SyncVectors.qrText())
        val peer = offer.inviterPeer
        assertEquals(offer.endpoint, SyncCoordinator.addressFromOffer(peer.copy(endpoint = null), SyncVectors.qrText()))
        assertEquals(offer.endpoint, SyncCoordinator.addressFromOffer(peer, SyncVectors.qrText(), offer.expiresAt))
        val expired = try {
            SyncCoordinator.addressFromOffer(peer, SyncVectors.qrText(), offer.expiresAt + 1); null
        } catch (e: SyncActionException) {
            e.reason
        }
        assertEquals("offer-used-or-expired", expired)
        val c = SyncVectors.identity("C")
        val bads = listOf(
            peer.copy(deviceId = c.deviceId), peer.copy(groupId = "other"),
            peer.copy(signingPublic = c.signingPublicKey), peer.copy(exchangePublic = c.exchangePublicKey),
        )
        for (bad in bads) {
            val e = try {
                SyncCoordinator.addressFromOffer(bad, SyncVectors.qrText()); null
            } catch (x: SyncActionException) {
                x
            }
            assertEquals("find-again-mismatch", e?.reason)
        }
    }

    // MARK: collections and shared collections (sub-plan 07 Task 5m; ports of the iPhone's 5g tests)

    /** A share test's phone, its coordinator on this test's event loop (shut down after the test). */
    private fun CoroutineScope.shareDevice(shared: MemoryFolder, folders: FolderOpening? = null, lan: FakeLan = FakeLan()): ShareDevice {
        val scope = CoroutineScope(coroutineContext.minusKey(Job) + SupervisorJob())
        scopes.add(scope)
        val d = ShareDevice(shared, clock, tmp.newFile(), scope, folders ?: FakeFolders(shared), lan)
        created.add(d.coordinator)
        return d
    }

    /** Puts [d]'s vault in a personal Wi-Fi group paired with a PC at a LAN address (its FakeLan answers with nothing). */
    private fun personalWifi(d: ShareDevice) {
        val me = DeviceIdentity.generate(random = SystemRandomSource())
        val pc = DeviceIdentity.generate(random = SystemRandomSource())
        val gid = java.util.UUID.randomUUID().toString()
        val state = SyncGroupState(gid, 1, ByteArray(32) { 9 }, me, d.slots.installId(), hasFolder = false)
        val s = d.store.snapshot
        d.store.commit(StoreChange(s.revision, s.records, s.meta, state))
        d.slots.setPairedPeer(PinnedPeer(pc.deviceId, gid, pc.signingPublicKey, pc.exchangePublicKey, LanEndpoint("192.168.1.20", 47821)))
    }

    private class SharedPair(val owner: ShareDevice, val member: ShareDevice, val cid: String, val itemId: String, val gid: String)

    /** The owner shares Family (one note) through [shared]; the member joins; the owner's run adopts and approves it. */
    private suspend fun CoroutineScope.sharedPair(shared: MemoryFolder, memberWifi: Boolean = false): SharedPair {
        val owner = shareDevice(shared)
        val member = shareDevice(shared)
        if (memberWifi) personalWifi(member)
        val (cid, itemId) = sharedNote(owner.store, clock.now)
        val created = owner.coordinator.createShare(cid, "content://share/owner", SharePasswords.FIRST, "Owner", membersCanEdit = true)
        assertNotNull(owner.coordinator.shareActionReason.value ?: "", created)
        val gid = created!!.groupId
        clock.now += 1
        val joined = member.coordinator.joinShare("content://share/member", SharePasswords.FIRST, "Member")
        assertEquals(member.coordinator.shareActionReason.value ?: "", gid, joined?.groupId)
        clock.now += 1
        owner.coordinator.sync(Trigger.MANUAL) // adopts the join: the member waits for approval
        val waiting = ShareGroups.pendingMembers(owner.store.snapshot, gid)
        assertEquals(listOf("Member"), waiting.map { it.name })
        val approved = owner.coordinator.approveShare(gid, waiting.map { it.deviceId })
        assertEquals(owner.coordinator.shareActionReason.value ?: "", waiting.map { it.deviceId }, approved?.map { it.deviceId })
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL)
        assertNotNull("the shared note arrived: ${member.coordinator.shareIssues.value}", member.store.snapshot.records[itemId])
        return SharedPair(owner, member, cid, itemId, gid)
    }

    private fun fullTrash() = LocalData(trash = List(LocalData.MAX_TRASH) { LocalData.TrashRow("{}", 0) })

    @Test fun the_personal_folder_run_writes_its_collections_capability() = test {
        seedEpoch1Folder()
        val store = LockedStore()
        val c = coordinator(store)
        assertTrue(c.actionError.value ?: "", c.joinFolder("content://picked/bm", SyncVectors.PASSWORD))
        val me = store.snapshot.sync!!.deviceId
        fun cap() = folder.snapshot().keys.filter { it.endsWith("/$me.lgkcol") || it.endsWith("/$me.lgkcol.lgksig") }
        assertEquals("the join's run wrote it: ${folder.snapshot().keys.sorted()}", 2, cap().size)
        // Gone from the folder (a cloud app lost it): the next ordinary run writes it again.
        for (path in cap()) folder.remove(path)
        clock.now += 1
        c.sync(Trigger.APP_OPEN)
        // This device's signed `.lgkcol` (and its signature): the other members learn it reads collections.
        assertEquals(folder.snapshot().keys.sorted().toString(), 2, cap().size)
        assertNull(store.snapshot.shares)
    }

    // MARK: removal v2 (spec 2026-11-26), the Wi-Fi initiator

    @Test fun wifi_stop_before_the_view_merges_nothing_and_skips_names_files_and_probe() = test {
        // Re-review R6: the `removals` exchange runs before the view; when it removes the peer (or this phone) the run
        // ends there: nothing is merged, and neither files, the heir probe nor names are asked.
        val store = LockedStore()
        val c = qrJoined(store)
        val pc = slots.pairedPeer()!!.deviceId
        val (id, wrapper) = noteRecord(7, title = "Never merged")
        lan.exchange = { peerStates(mapOf(id to wrapper), pc, clock.now) }
        lan.preIssues = listOf(SyncIssue("removal-conflict", "a: b"))
        lan.ended = app.localgatekeys.core.sync.RunReport(issues = listOf(SyncIssue("peer-revoked", pc)), wrote = true)
        val names = lan.nameExchanges
        val probes = lan.heirProbes
        val views = lan.exchanges
        clock.now += 1
        c.sync(Trigger.MANUAL)
        assertNull("nothing is merged", store.snapshot.records[id])
        assertEquals("no view after a stop", views, lan.exchanges)
        assertEquals(c.issues.value.toString(), listOf("removal-conflict", "peer-revoked"), c.issues.value.map { it.kind })
        assertEquals("no name exchange after a stop", names, lan.nameExchanges)
        assertEquals("no heir probe after a stop", probes, lan.heirProbes)
    }

    @Test fun wifi_pre_view_reports_are_shown_with_the_merge_and_with_a_failure() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val pc = slots.pairedPeer()!!.deviceId
        val (id, wrapper) = noteRecord(9, title = "Merged after the records")
        lan.exchange = { peerStates(mapOf(id to wrapper), pc, clock.now) }
        lan.preIssues = listOf(SyncIssue("removal-refused-member", pc))
        clock.now += 1
        c.sync(Trigger.MANUAL)
        assertEquals(wrapper, store.snapshot.records[id])
        assertEquals(c.issues.value.toString(), "removal-refused-member", c.issues.value.first().kind)
        // A view refused afterwards (another key at this epoch): the pre-view reports stay with the failure.
        lan.exchange = { throw app.localgatekeys.core.lan.LanSyncException("key-mismatch", pc) }
        clock.now += 1
        c.sync(Trigger.MANUAL)
        // Shown by importance: the error first.
        assertEquals(c.issues.value.toString(), listOf("key-mismatch", "removal-refused-member"), c.issues.value.map { it.kind })
    }

    @Test fun wifi_merge_lands_after_a_save_during_the_exchange() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val pc = slots.pairedPeer()!!.deviceId
        val (id, wrapper) = noteRecord(8, title = "Merged after a mid-run save")
        lan.exchange = { peerStates(mapOf(id to wrapper), pc, clock.now) }
        var session: app.localgatekeys.core.lan.LanRemovalSession? = null
        // As `notePeerEpoch` does inside `LanClient.exchange`: one commit to the store while the exchange runs.
        lan.during = { s ->
            session = s
            val snap = store.load()
            store.commit(StoreChange(snap.revision, snap.records, snap.meta, snap.sync!!.copy(pairedSeenEpochs = mapOf(pc to 1L))))
        }
        clock.now += 1
        c.sync(Trigger.MANUAL)
        assertNotNull("the app passes a removal session", session)
        assertEquals(store.snapshot.sync!!.groupId, session!!.paired?.groupId)
        assertEquals(wrapper, store.snapshot.records[id])
        assertEquals(mapOf(pc to 1L), store.snapshot.sync!!.pairedSeenEpochs)
        assertTrue(c.issues.value.toString(), c.issues.value.none { it.kind == "busy" })
    }

    @Test fun a_nickname_wins_is_shown_in_the_removal_and_goes_with_the_device() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val snap = store.load()
        val state = snap.sync!!
        val tablet = app.localgatekeys.core.lan.LanPeer(
            "d2222222-0000-4000-8000-00000000000e", state.groupId, "Tablet", null, ByteArray(32) { 5 }, ByteArray(32) { 6 },
            pairedAt = clock.now, hello = 3,
        )
        store.commit(StoreChange(snap.revision, snap.records, snap.meta, state.copy(lanPeers = listOf(tablet))))
        assertFalse(c.setNickname(tablet.deviceId, "bad\u0001name"))
        assertTrue(c.setNickname(tablet.deviceId, "  Kitchen tablet "))
        assertEquals(mapOf(tablet.deviceId to "Kitchen tablet"), c.membership.value.nicknames)
        assertEquals("Kitchen tablet", c.membership.value.allNames()[tablet.deviceId])
        // Kept only in this phone's sealed slots: not in the store's group state.
        assertFalse(store.snapshot.sync.toString().contains("Kitchen"))
        assertTrue(c.removeDevices(listOf(tablet.deviceId), lost = true))
        assertTrue((c.actionInfo.value ?: "").startsWith("Kitchen tablet"))
        assertEquals(emptyMap<String, String>(), slots.nicknames())
        assertEquals(emptyMap<String, String>(), c.membership.value.nicknames)
    }

    @Test fun own_device_name_is_the_stored_one_else_the_default() = test {
        var stored: String? = null
        val d = deps().copy(deviceName = "Pixel 9", storedName = { stored }, saveStoredName = { stored = it })
        val c = coordinator(LockedStore(), d)
        assertEquals("Pixel 9", c.ownDeviceName())
        assertNull(c.storedDeviceName())
        assertTrue(c.setOwnDeviceName("  Ilias phone "))
        assertEquals("Ilias phone", stored)
        assertEquals("Ilias phone", c.ownDeviceName())
        assertFalse(c.setOwnDeviceName("x".repeat(65)))
        assertTrue(c.setOwnDeviceName("   "))
        assertNull(stored)
        assertEquals("Pixel 9", c.ownDeviceName())
        assertEquals("Pixel 9", c.defaultDeviceName())
    }

    @Test fun lost_removal_in_a_wifi_only_group_needs_no_password_and_shows_the_checklist() = test {
        val store = LockedStore()
        val c = qrJoined(store)
        val snap = store.load()
        val state = snap.sync!!
        val tablet = app.localgatekeys.core.lan.LanPeer(
            "d2222222-0000-4000-8000-00000000000e", state.groupId, "Tablet", null, ByteArray(32) { 5 }, ByteArray(32) { 6 },
            pairedAt = clock.now, hello = 3,
        )
        store.commit(StoreChange(snap.revision, snap.records, snap.meta, state.copy(lanPeers = listOf(tablet))))
        c.refreshMembership()
        val folder = c.membership.value.hasFolder
        assertFalse(folder)
        val lost = RemovalText.afterAnswer(stillHave = false)
        assertFalse(RemovalText.needsPassword(lost, folder))
        // The plain path refuses a password (desktop `invalid`); nothing changes.
        assertFalse(c.removeDevices(listOf(tablet.deviceId), lost = false, newPassword = "x"))
        assertNotNull(c.actionError.value)
        assertFalse(store.snapshot.sync!!.lanPeers.single().revoked)
        assertTrue(c.actionError.value ?: "", c.removeDevices(listOf(tablet.deviceId), lost = true))
        val after = store.snapshot.sync!!
        assertEquals(state.epoch, after.epoch)
        assertTrue(after.key.contentEquals(state.key))
        assertTrue(after.lanPeers.single { it.deviceId == tablet.deviceId }.revoked)
        assertTrue(tablet.deviceId in app.localgatekeys.core.sync.RemovalRecords.removedDeviceIds(after))
        val info = c.actionInfo.value ?: ""
        assertTrue(info, info.startsWith("Tablet") && info.endsWith("was removed. Your other devices update on their own."))
        assertEquals(RemoveStep.CHECKLIST, RemovalText.afterRemove(lost))
        assertEquals(4, RemovalText.checklist(folder).size)
    }

    @Test fun wifi_asks_features_once_then_sends_collection_states() = test {
        lan.features = true
        val store = LockedStore()
        val c = qrJoined(store)
        val pc = slots.pairedPeer()!!.deviceId
        // The first exchange sent no collection state, then asked and recorded the answer after the merge.
        assertEquals(1, lan.featureAsks)
        assertEquals(listOf(pc), store.snapshot.sync?.collectionPeers)
        val (change, cid) = CollectionCatalog.create("Family", snapshot = store.snapshot, now = clock.now)
        store.commit(change)
        c.sync(Trigger.MANUAL)
        assertEquals("a listed peer is not asked again", 1, lan.featureAsks)
        assertTrue(lan.sent.last().any { it.itemId == CollectionStates.CATALOG_PREFIX + cid })
    }

    @Test fun wifi_records_an_older_peer_and_asks_again_after_no_answer() = test {
        lan.features = null // no answer: nothing recorded, asked again
        val store = LockedStore()
        val c = qrJoined(store)
        assertEquals(1, lan.featureAsks)
        assertEquals(emptyList<String>(), store.snapshot.sync?.collectionPeers)
        val (change, cid) = CollectionCatalog.create("Family", snapshot = store.snapshot, now = clock.now)
        store.commit(change)
        c.sync(Trigger.MANUAL)
        assertEquals(2, lan.featureAsks)
        lan.features = false // an older app: never sent collection states
        c.sync(Trigger.MANUAL)
        assertEquals(3, lan.featureAsks)
        assertEquals(emptyList<String>(), store.snapshot.sync?.collectionPeers)
        assertTrue(lan.sent.none { sent -> sent.any { CollectionStates.isStateId(it.itemId) } })
        assertNotNull(store.snapshot.records[CollectionStates.CATALOG_PREFIX + cid])
    }

    @Test fun share_runs_come_after_the_personal_run_and_a_free_device_only_checks_the_keyring() = test {
        val order = RunOrder()
        lan.exchange = { order.add("personal"); emptyList() }
        inviterAnswers()
        val shared = MemoryFolder()
        val ordered = OrderedFolders(FakeFolders(shared), order)
        val store = LockedStore()
        val local = InMemoryLocalData()
        var pro = true
        val c = coordinator(store, deps(SyncVectors.identity("B")).copy(folders = ordered))
        c.shareTrash = local
        c.isPro = { pro }
        assertTrue(c.actionError.value ?: "", c.joinByQr(SyncVectors.qrText()))
        val (cid, itemId) = sharedNote(store, clock.now)

        val group = c.createShare(cid, "content://share/9", SharePasswords.FIRST, "Phone", membersCanEdit = true)
        assertNotNull(c.shareActionReason.value ?: "", group)
        val gid = group!!.groupId
        assertEquals(emptyList<SyncIssue>(), c.shareIssues.value[gid])
        val own = ShareGroups.records(store.snapshot)[gid]!!.state.deviceId
        assertNotNull("the share run wrote its view", shared.get("LocalGateKeys Sync/devices/$own.lgksync"))
        assertNotNull(store.snapshot.records[itemId])

        order.clear()
        c.sync(Trigger.MANUAL)
        assertEquals(listOf("personal", "share"), order.events)
        assertEquals(emptyList<SyncIssue>(), c.shareIssues.value[gid])

        // Free: the share run does its keyring step only (it would repair a damaged keyring; final review A2), so the
        // folder is read but, with a current keyring, not changed and no view is written; the status says why. Personal
        // sync goes on.
        pro = false
        val before = shared.snapshot()
        order.clear()
        c.sync(Trigger.MANUAL)
        assertEquals(listOf("personal", "share"), order.events)
        assertEquals(before, shared.snapshot())
        assertEquals(listOf(SyncIssue("pro-required", gid)), c.shareIssues.value[gid])
        val status = c.shareStatus(gid)!!
        assertEquals(SyncWording.Severity.WARNING, status.severity)
        assertEquals(SyncWording(EnglishTxt()).shareCopy(SyncIssue("pro-required")), status.text)
        // Nor can it share another collection (refused before any key derivation or folder access).
        val (other, otherId) = CollectionCatalog.create("Work", snapshot = store.snapshot, now = clock.now)
        store.commit(other)
        order.clear()
        assertNull(c.createShare(otherId, "content://share/8", SharePasswords.FIRST, "Phone", membersCanEdit = false))
        assertEquals("pro-required", c.shareActionReason.value)
        assertFalse(order.events.contains("share"))
        assertEquals(1, ShareGroups.records(store.snapshot).size)
    }

    @Test fun a_refused_join_leaves_no_share_record_and_a_used_folder_is_refused() = test {
        val shared = MemoryFolder()
        val owner = shareDevice(shared)
        val (cid, _) = sharedNote(owner.store, clock.now)
        assertNotNull(
            owner.coordinator.shareActionReason.value ?: "",
            owner.coordinator.createShare(cid, "content://share/1", SharePasswords.FIRST, "Owner", membersCanEdit = true),
        )
        // The folder already holds a share: sharing another collection there is refused and changes nothing.
        val (more, moreId) = CollectionCatalog.create("More", snapshot = owner.store.snapshot, now = clock.now)
        owner.store.commit(more)
        val ring = shared.get(FolderLayout.KEYRING_PATH)!!.toList()
        assertNull(owner.coordinator.createShare(moreId, "content://share/1", SharePasswords.FIRST, "Owner", membersCanEdit = true))
        assertEquals("folder-in-use", owner.coordinator.shareActionReason.value)
        assertEquals(1, owner.shares.size)
        assertEquals(ring, shared.get(FolderLayout.KEYRING_PATH)!!.toList())
        // A folder that cannot be checked counts as used (fails closed): nothing is shared over it.
        val unchecked = object : FolderAccess by shared {
            override fun exists(path: String): Boolean = throw java.io.IOException("provider gone")
        }
        val broken = shareDevice(shared, folders = FolderOpening { unchecked })
        val (made, madeId) = CollectionCatalog.create("Elsewhere", snapshot = broken.store.snapshot, now = clock.now)
        broken.store.commit(made)
        assertNull(broken.coordinator.createShare(madeId, "content://share/x", SharePasswords.FIRST, "B", membersCanEdit = false))
        assertEquals("folder-in-use", broken.coordinator.shareActionReason.value)
        assertNull(broken.store.snapshot.shares)

        val member = shareDevice(shared)
        val commits = member.store.commits
        assertNull(member.coordinator.joinShare("content://share/2", "not the share password at all 9", "Member"))
        assertEquals("password", member.coordinator.shareActionReason.value)
        assertNull(member.store.snapshot.shares)
        assertEquals(commits, member.store.commits)
        assertEquals(ring, shared.get(FolderLayout.KEYRING_PATH)!!.toList())
        // A free device is refused before the folder is read.
        member.pro = false
        assertNull(member.coordinator.joinShare("content://share/2", SharePasswords.FIRST, "Member"))
        assertEquals("pro-required", member.coordinator.shareActionReason.value)
        assertNull(member.store.snapshot.shares)
        assertEquals(0, CollectionCatalog.collections(member.store.snapshot).size)
    }

    @Test fun a_removal_notice_moves_the_items_to_recently_deleted_and_is_reported_on_the_collection() = test {
        val p = sharedPair(MemoryFolder())
        assertEquals(listOf(p.cid), CollectionCatalog.memberships(p.itemId, p.member.store.snapshot))

        // The owner removes the member: a new password, the notice, the rotated keyring.
        clock.now += 1
        val memberId = p.member.shares[p.gid]!!.state.deviceId
        assertFalse(p.owner.coordinator.removeShareMember(p.gid, memberId, SharePasswords.SECOND, "typo"))
        assertEquals("password-mismatch", p.owner.coordinator.shareActionReason.value)
        assertTrue(
            p.owner.coordinator.shareActionReason.value ?: "",
            p.owner.coordinator.removeShareMember(p.gid, memberId, SharePasswords.SECOND, SharePasswords.SECOND),
        )
        assertTrue(p.owner.coordinator.shareRemovalWritten.value)

        clock.now += 1
        p.member.coordinator.sync(Trigger.MANUAL)
        // The shared note left the vault for Recently deleted (with its collection); the group is forgotten.
        assertNull(p.member.store.snapshot.records[p.itemId])
        assertEquals(listOf(p.itemId), p.member.trashIds())
        val row = p.member.local.localData!!.trash.single().record() as JsonValue.Obj
        assertEquals(JsonValue.Arr(listOf(JsonValue.Str(p.cid))), row.fields["collection_ids"])
        assertEquals(0, p.member.shares.size)
        // Reported on the collection, which stays (the group is gone).
        val issue = p.member.coordinator.removedShares.value[p.cid]
        assertEquals(SyncIssue("share-removed", p.cid), issue)
        assertEquals(listOf(issue), p.member.coordinator.shareIssues.value[p.gid])
        val status = SyncWording(EnglishTxt()).shareStatus(issue!!)
        assertEquals("You were removed from this shared collection. Its items on this phone were moved to Recently deleted.", status.text)
        assertFalse(status.joinAgain)
        assertEquals(listOf(p.cid), CollectionCatalog.collections(p.member.store.snapshot).map { it.id })
        // The owner keeps everything.
        assertNotNull(p.owner.store.snapshot.records[p.itemId])
    }

    @Test fun a_removal_with_a_full_trash_waits_and_says_so() = test {
        val p = sharedPair(MemoryFolder())
        clock.now += 1
        val memberId = p.member.shares[p.gid]!!.state.deviceId
        assertTrue(p.owner.coordinator.removeShareMember(p.gid, memberId, SharePasswords.SECOND, SharePasswords.SECOND))
        p.member.local.commitLocalData(fullTrash())
        clock.now += 1
        p.member.coordinator.sync(Trigger.MANUAL)
        // Nothing moved, nothing lost: the item and the group stay until Recently deleted has room.
        assertNotNull(p.member.store.snapshot.records[p.itemId])
        assertEquals(1, p.member.shares.size)
        assertEquals(listOf("trash-full"), p.member.coordinator.shareIssues.value[p.gid]?.map { it.kind })
        assertEquals(
            "You were removed from this shared collection, but Recently deleted is full. Empty Recently deleted so its items can be moved there.",
            p.member.coordinator.shareStatus(p.gid)?.text,
        )
        p.member.local.commitLocalData(LocalData())
        clock.now += 1
        p.member.coordinator.sync(Trigger.MANUAL)
        assertNull(p.member.store.snapshot.records[p.itemId])
        assertEquals(listOf(p.itemId), p.member.trashIds())
    }

    @Test fun share_passwords_are_never_stored() = test {
        val shared = MemoryFolder()
        val owner = shareDevice(shared)
        val member = shareDevice(shared)
        val (cid, _) = sharedNote(owner.store, clock.now)
        val gid = owner.coordinator.createShare(cid, "content://share/1", SharePasswords.FIRST, "Owner", membersCanEdit = false)!!.groupId
        clock.now += 1
        assertNotNull(member.coordinator.shareActionReason.value ?: "", member.coordinator.joinShare("content://share/2", SharePasswords.FIRST, "Member"))
        val memberId = member.shares[gid]!!.state.deviceId
        clock.now += 1
        owner.coordinator.sync(Trigger.MANUAL)
        assertTrue(
            owner.coordinator.shareActionReason.value ?: "",
            owner.coordinator.removeShareMember(gid, memberId, SharePasswords.SECOND, SharePasswords.SECOND),
        )
        fun ByteArray.has(needle: String): Boolean {
            val n = needle.toByteArray(Charsets.UTF_8)
            return (0..(size - n.size)).any { i -> n.indices.all { this[i + it] == n[it] } }
        }
        for (d in listOf(owner, member)) {
            val s = d.store.snapshot
            var bytes = CanonicalJson.encode(JsonValue.Obj(s.records), Dialect.UTF8)
            s.shares?.let { bytes += CanonicalJson.encode(it, Dialect.UTF8) }
            for (slot in Slot.values()) {
                bytes += try {
                    d.slots.read(slot) ?: ByteArray(0)
                } catch (e: Exception) {
                    ByteArray(0)
                }
            }
            val described = ShareGroups.records(s).toString() + s.toString() + d.coordinator.toString()
            for (password in listOf(SharePasswords.FIRST, SharePasswords.SECOND)) {
                assertFalse(bytes.has(password))
                assertFalse(described.contains(password))
            }
        }
        for ((_, file) in shared.files) {
            assertFalse(file.has(SharePasswords.FIRST))
            assertFalse(file.has(SharePasswords.SECOND))
        }
    }

    @Test fun an_item_a_share_brings_back_leaves_recently_deleted_in_a_vault_with_a_personal_group() = test {
        val p = sharedPair(MemoryFolder(), memberWifi = true)
        val member = p.member
        member.coordinator.sync(Trigger.MANUAL) // the personal run now holds the shared note live
        assertNotNull(member.store.snapshot.records[p.itemId])

        // The owner takes the note out of the share while the member's Recently deleted is full: the share's delete waits,
        // and says why (never `busy`).
        member.local.commitLocalData(fullTrash())
        setCollections(p.owner.store, p.itemId, emptyList())
        clock.now += 1
        p.owner.coordinator.sync(Trigger.MANUAL)
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL)
        val refused = member.coordinator.shareIssues.value[p.gid]!!
        assertTrue(refused.toString(), SyncIssue("trash-full", ShareRuns.RUN_DETAIL) in refused)
        assertFalse(refused.any { it.kind == "busy" })
        val words = SyncWording(EnglishTxt())
        assertEquals(words.text(SyncIssue("trash-full")), member.coordinator.shareStatus(p.gid)?.text)
        assertNotNull(member.store.snapshot.records[p.itemId])

        // Room again: the note goes to Recently deleted, and the next personal run makes its personal meta a tombstone.
        member.local.commitLocalData(LocalData())
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL)
        assertNull(member.store.snapshot.records[p.itemId])
        assertEquals(listOf(p.itemId), member.trashIds())
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL)
        assertEquals(true, member.store.snapshot.meta[p.itemId]?.deleted)

        // The owner puts it back in the share: it comes back live here and leaves Recently deleted.
        setCollections(p.owner.store, p.itemId, listOf(p.cid))
        clock.now += 1
        p.owner.coordinator.sync(Trigger.MANUAL)
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL)
        assertNotNull(member.coordinator.shareIssues.value.toString(), member.store.snapshot.records[p.itemId])
        assertEquals(emptyList<String>(), member.trashIds())

        // Without Recently deleted no share runs, and the share says so rather than looking synced.
        member.coordinator.shareTrash = null
        member.coordinator.sync(Trigger.MANUAL)
        assertTrue(member.coordinator.shareRan(p.gid))
        assertEquals(listOf(SyncIssue("item-error", ShareRuns.RUN_DETAIL)), member.coordinator.shareIssues.value[p.gid])
        assertEquals(words.text(SyncIssue("apply-failed")), member.coordinator.shareStatus(p.gid)?.text)
        assertFalse(member.coordinator.shareRan("00000000-0000-4000-8000-0000000000ff"))
        // A free device says it needs Pro, as its runs would (5g review R4), not that Recently deleted failed.
        member.pro = false
        member.coordinator.sync(Trigger.MANUAL)
        assertEquals(listOf(SyncIssue("pro-required", p.gid)), member.coordinator.shareIssues.value[p.gid])
    }

    @Test fun choosing_a_shared_collections_folder_again_is_not_a_damaged_key_file() = test {
        val me = DeviceIdentity.generate(random = SystemRandomSource())
        val state = SyncGroupState(java.util.UUID.randomUUID().toString(), 1, ByteArray(32) { 1 }, me, slots.installId(), hasFolder = true)
        val store = LockedStore(StoreSnapshot(sync = state))
        // Any keyring with the share fields is a shared collection's (`Keyring.parse` refuses it as `share-group`).
        folder.put(FolderLayout.KEYRING_PATH, """{"metadata":{},"owner_sig":"x"}""".toByteArray())
        val c = coordinator(store)
        assertFalse(c.joinFolder("content://picked/again", SyncVectors.PASSWORD))
        val words = SyncWording(EnglishTxt())
        assertEquals(words.errorText("share-group"), c.actionError.value)
        assertTrue(c.actionError.value != words.errorText("keyring-corrupt"))
        assertNull(slots.read(Slot.FOLDER_URI))
        assertEquals(0, store.commits)
    }

    @Test fun a_damaged_share_store_fails_closed_and_runs_no_share() = test {
        val shared = MemoryFolder()
        val d = shareDevice(shared)
        // A share store that does not decode: no share runs, no folder opened, the status says so.
        d.store.commit(StoreChange(0, emptyMap(), emptyMap(), null, StoreChange.Shares.Replace(JsonValue.Str("damaged"))))
        d.coordinator.sync(Trigger.MANUAL)
        assertEquals(listOf("state-corrupt"), d.coordinator.shareIssues.value[""]?.map { it.kind })
        assertTrue(shared.files.isEmpty())
        // The personal Wi-Fi run still runs, with no share link published (links unknown: they wait).
        personalWifi(d)
        d.lan.features = true
        val (change, _) = CollectionCatalog.create("Family", snapshot = d.store.snapshot, now = clock.now)
        d.store.commit(change)
        d.coordinator.sync(Trigger.MANUAL)
        d.coordinator.sync(Trigger.MANUAL)
        assertTrue(d.lan.exchanges >= 2)
        assertTrue(d.lan.sent.last().any { it.itemId.startsWith(CollectionStates.CATALOG_PREFIX) })
        assertTrue(d.lan.sent.none { sent -> sent.any { it.itemId.startsWith(CollectionStates.LINK_PREFIX) } })
    }

    @Test fun a_damaged_store_holding_a_real_share_runs_no_share_and_changes_nothing() = test {
        // Final wave (5m review finding 2): damage a store that holds a created and synced share, with an edit of the
        // shared item waiting, so a share run would have something to write.
        val shared = MemoryFolder()
        val owner = shareDevice(shared)
        val (cid, itemId) = sharedNote(owner.store, clock.now)
        val gid = checkNotNull(
            owner.coordinator.createShare(cid, "content://share/owner", SharePasswords.FIRST, "Owner", membersCanEdit = true),
        ) { owner.coordinator.shareActionReason.value ?: "" }.groupId
        clock.now += 1
        owner.coordinator.sync(Trigger.MANUAL)
        assertEquals(emptyList<SyncIssue>(), owner.coordinator.shareIssues.value[gid])
        var s = owner.store.snapshot
        val (_, edited) = noteRecord(7, "Edited")
        owner.store.commit(StoreChange(s.revision, s.records + (itemId to edited), s.meta, s.sync))
        s = owner.store.snapshot
        owner.store.commit(StoreChange(s.revision, s.records, s.meta, s.sync, StoreChange.Shares.Replace(JsonValue.Str("damaged"))))
        val folderBefore = shared.snapshot()
        val recordsBefore = owner.store.snapshot.records
        val metaBefore = owner.store.snapshot.meta
        clock.now += 1
        owner.coordinator.sync(Trigger.MANUAL)
        assertEquals(listOf("state-corrupt"), owner.coordinator.shareIssues.value[""]?.map { it.kind })
        assertEquals("no share run wrote the edit", folderBefore, shared.snapshot())
        assertEquals(recordsBefore, owner.store.snapshot.records)
        assertEquals(metaBefore, owner.store.snapshot.meta)
    }

    @Test fun a_personal_folder_peer_never_changes_an_item_of_a_view_only_share() = test {
        // Final wave (5m review finding 1): the personal folder run gets this device's share records
        // (`collectionShares`); without them a personal peer could change an item of a view-only share here.
        seedEpoch1Folder()
        val shared = MemoryFolder()
        val personal = FakeFolders(folder)
        val share = FakeFolders(shared)
        val routed = FolderOpening { uri -> if (uri == "content://picked/bm") personal.open(uri) else share.open(uri) }
        val owner = shareDevice(shared)
        val member = shareDevice(shared, folders = routed)
        assertTrue(member.coordinator.actionError.value ?: "", member.coordinator.joinFolder("content://picked/bm", SyncVectors.PASSWORD))
        val (cid, itemId) = sharedNote(owner.store, clock.now)
        val gid = checkNotNull(
            owner.coordinator.createShare(cid, "content://share/owner", SharePasswords.FIRST, "Owner", membersCanEdit = false),
        ) { owner.coordinator.shareActionReason.value ?: "" }.groupId
        clock.now += 1
        assertEquals(member.coordinator.shareActionReason.value ?: "", gid,
            member.coordinator.joinShare("content://share/member", SharePasswords.FIRST, "Member")?.groupId)
        clock.now += 1
        owner.coordinator.sync(Trigger.MANUAL)
        assertNotNull(owner.coordinator.approveShare(gid, ShareGroups.pendingMembers(owner.store.snapshot, gid).map { it.deviceId }))
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL)
        clock.now += 1
        member.coordinator.sync(Trigger.MANUAL) // the personal run now holds the shared item too
        assertEquals(setOf(cid), ShareGroups.readOnlyCollectionIds(member.store.snapshot))
        val before = checkNotNull(member.store.snapshot.records[itemId])
        val vv = checkNotNull(member.store.snapshot.meta[itemId]) { "the personal run published it" }.vv

        // Personal peer A (the vectors' device) publishes an edit of that item, a version above this device's.
        val state = checkNotNull(member.store.snapshot.sync)
        val gk = GroupKey(state.groupId, state.epoch, state.key)
        val a = SyncVectors.identity("A")
        val path = "LocalGateKeys Sync/devices/${a.deviceId}.lgksync"
        val (header, states) = ViewFile.decode(folder.get(path)!!, gk, a.deviceId)
        val (_, changed) = noteRecord(7, "Changed by a personal peer")
        val edit = ItemState(itemId, vv + (a.deviceId to 1_000L), false, null, changed)
        clock.now += 60
        val next = ViewFile.encode(gk, a.deviceId, header.counter + 1, states + edit, clock, SystemRandomSource())
        folder.put(path, next)
        folder.put(FolderLayout.signatureFile(a.deviceId)!!, ViewSignature.sign(next, ViewFile.decodeHeader(next), a))
        member.coordinator.sync(Trigger.MANUAL)
        assertEquals(header.counter + 1, member.store.snapshot.sync!!.lastSeen[a.deviceId])
        assertEquals("the view-only item is not changed by a personal peer", before, member.store.snapshot.records[itemId])
    }

    @Test fun share_folders_keep_their_permission_and_lose_it_once_left() = test {
        val shared = MemoryFolder()
        val folders = FakeFolders(shared)
        val owner = shareDevice(shared, folders = folders)
        val (cid, _) = sharedNote(owner.store, clock.now)
        val gid = owner.coordinator.createShare(cid, "content://share/kept", SharePasswords.FIRST, "Owner", membersCanEdit = true)!!.groupId
        // A personal pick cancelled meanwhile gives up every other folder, but never the share's.
        owner.coordinator.releaseUnusedFolders()
        assertEquals(setOf("content://share/kept"), folders.keptAll.last())
        // Stopped sharing: its folder is given up too.
        assertTrue(owner.coordinator.leaveShare(gid))
        assertEquals(0, owner.shares.size)
        assertNull(folders.kept.last())
    }
}
