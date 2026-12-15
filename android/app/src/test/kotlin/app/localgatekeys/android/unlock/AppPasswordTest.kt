package app.localgatekeys.android.unlock

import app.localgatekeys.android.i18n.EnglishTxt
import app.localgatekeys.android.settings.AppSettings
import app.localgatekeys.android.settings.AutoLockDelay
import app.localgatekeys.android.settings.IdleLock
import app.localgatekeys.android.settings.MemoryStore
import app.localgatekeys.android.vault.AppPasswordAttempts
import app.localgatekeys.android.vault.AppPasswordFiles
import app.localgatekeys.android.vault.AppPasswordLock
import app.localgatekeys.android.vault.AppPasswordRequiredException
import app.localgatekeys.android.vault.AppPasswordWaitException
import app.localgatekeys.android.vault.BiometricChangedException
import app.localgatekeys.android.vault.BootClock
import app.localgatekeys.android.vault.FakeVaultKey
import app.localgatekeys.android.vault.Slot
import app.localgatekeys.core.crypto.AppPasswordException
import app.localgatekeys.core.crypto.AppPasswordParams
import app.localgatekeys.core.crypto.AppPasswordRecord
import app.localgatekeys.core.primitives.SystemRandomSource
import java.io.File
import javax.crypto.Cipher
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** Task 7 on Android: the app password around the unchanged local key (opener, Settings controller, erase). */
class AppPasswordTest {
    private lateinit var base: File
    private lateinit var dirs: VaultDirs
    private lateinit var systemKey: RecordingVaultKey
    private lateinit var bioKey: FakeVaultKey
    private lateinit var settings: AppSettings
    private lateinit var clock: TestClock
    private val boot = object : BootClock {
        override var elapsed = 1_000L
        override var boot = 7L
    }
    private lateinit var lock: AppPasswordLock
    private lateinit var controller: AppPasswordController
    private val random = SystemRandomSource()
    private val cheap = AppPasswordParams(memoryKiB = 8192, iterations = 1, parallelism = 1)
    private val systemPrompts = mutableListOf<String>()
    private val bioPrompts = mutableListOf<String>()
    private var bioFails: Exception? = null

    private val authenticator = object : Authenticator {
        override suspend fun authenticate(reason: String, cipher: Cipher?): Cipher? { systemPrompts += reason; return cipher }
        override suspend fun authenticateBiometric(reason: String, cipher: Cipher): Cipher? {
            bioPrompts += reason
            bioFails?.let { throw it }
            return cipher
        }
        override fun cancel() {}
    }

    @Before fun setUp() {
        base = tempDir("app-password")
        dirs = VaultDirs.under(base)
        systemKey = RecordingVaultKey()
        bioKey = FakeVaultKey()
        settings = AppSettings(MemoryStore())
        clock = TestClock(1_000_000)
        lock = AppPasswordLock(AppPasswordFiles.under(base), bioKey, random, AppPasswordAttempts.of(settings), clock, bootClock = boot)
        controller = AppPasswordController(dirs, systemKey, lock, random, authenticator, cryptoBound = true, params = cheap, t = EnglishTxt())
    }

    private fun opener() = VaultOpener(dirs, systemKey, random, null, cryptoBound = true, appPassword = lock)

    private fun open(credential: UnlockCredential = UnlockCredential.System): UnlockedVault = runBlocking {
        opener().open(
            authenticate = { c -> systemPrompts += "system"; c },
            credential = credential,
            authenticateBiometric = { c -> authenticator.authenticateBiometric("bio", c) },
        )
    }

    private fun pw(s: String) = AppPasswordRecord.passwordBytes(s)

    private fun thrown(block: () -> Unit): Exception {
        try { block() } catch (e: Exception) { return e }
        fail("expected an exception"); throw AssertionError()
    }

    /** A vault opened the old way, with one secret, then the app password turned on. Returns the phrase. */
    private fun vaultWithPassword(password: String = "river otter lantern 42", biometric: Boolean = false): String {
        val v = open()
        v.slots.write(Slot.INSTALL_ID, byteArrayOf(9, 9))
        val key = v.localKey.copyOf()
        v.close()
        return runBlocking {
            val created = controller.prepare(key, pw(password))
            controller.commit(created, key, biometric)
            key.fill(0)
            created.phrase
        }
    }

    @Test fun migration_without_a_password_file_today_s_unlock_is_unchanged() {
        val v = open()
        v.close()
        systemPrompts.clear()
        val again = open()
        assertEquals(listOf("system"), systemPrompts)
        assertFalse(lock.isOn())
        again.close()
        assertTrue(thrown { open(UnlockCredential.Password(pw("x"))) } is IllegalStateException)
    }

    @Test fun turning_on_removes_the_passcode_capable_key_and_the_password_opens_the_same_vault() {
        vaultWithPassword()
        assertTrue(lock.isOn())
        assertFalse("passcode-capable key deleted", systemKey.exists())
        assertFalse("vault-key.bin deleted", dirs.wrappedKey.exists())
        systemPrompts.clear()
        // The system prompt (screen lock) cannot open it any more.
        assertTrue(thrown { open() } is AppPasswordRequiredException)
        assertTrue(systemPrompts.isEmpty())
        val v = open(UnlockCredential.Password(pw("river otter lantern 42")))
        assertArrayEquals(byteArrayOf(9, 9), v.slots.read(Slot.INSTALL_ID))
        v.close()
    }

    @Test fun the_password_bytes_are_zeroed_after_use() {
        vaultWithPassword()
        val bytes = pw("river otter lantern 42")
        open(UnlockCredential.Password(bytes)).close()
        assertTrue(bytes.all { it == 0.toByte() })
    }

    @Test fun wrong_password_fails_and_the_delay_starts_at_the_fifth() {
        vaultWithPassword()
        repeat(4) {
            val e = thrown { open(UnlockCredential.Password(pw("wrong"))) }
            assertEquals(AppPasswordException.Kind.WRONG_PASSWORD, (e as AppPasswordException).kind)
        }
        assertEquals(0, lock.waitSeconds())
        thrown { open(UnlockCredential.Password(pw("wrong"))) }
        assertEquals(30, lock.waitSeconds())
        // Even the right password waits.
        assertTrue(thrown { open(UnlockCredential.Password(pw("river otter lantern 42"))) } is AppPasswordWaitException)
        clock.now += 30; boot.elapsed += 30
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
        assertEquals(0, settings.appPasswordFailures)
    }

    @Test fun recovery_phrase_unlocks_and_sets_the_new_password() {
        val phrase = vaultWithPassword()
        val v = open(UnlockCredential.Recovery(phrase, pw("a fresh new password 7")))
        assertArrayEquals(byteArrayOf(9, 9), v.slots.read(Slot.INSTALL_ID))
        v.close()
        open(UnlockCredential.Password(pw("a fresh new password 7"))).close()
        assertTrue(thrown { open(UnlockCredential.Password(pw("river otter lantern 42"))) } is AppPasswordException)
        // The phrase still works afterwards.
        open(UnlockCredential.Recovery(phrase, pw("third password here 9"))).close()
    }

    /** 2026-11-28: the phrase as people write it (numbered as the setup screen shows it, commas, line breaks, capitals). */
    @Test fun recovery_phrase_with_commas_and_numbers_unlocks() {
        val phrase = vaultWithPassword()
        val words = phrase.split(" ")
        val written = listOf(
            words.joinToString(", "),
            words.joinToString(","),
            words.withIndex().joinToString("\n") { (i, w) -> "${i + 1}. ${w.replaceFirstChar(Char::uppercase)}," },
            words.withIndex().joinToString("  ") { (i, w) -> "${i + 1}) ${w.uppercase()}" },
        )
        for ((n, text) in written.withIndex()) {
            open(UnlockCredential.Recovery(text, pw("fresh password number $n"))).close()
            open(UnlockCredential.Password(pw("fresh password number $n"))).close()
        }
        assertEquals(0, settings.appPasswordFailures)
    }

    @Test fun a_wrong_phrase_counts_as_a_wrong_try() {
        vaultWithPassword()
        val other = AppPasswordRecord.create(random.bytes(32), pw("p"), random, cheap).phrase
        val e = thrown { open(UnlockCredential.Recovery(other, pw("new one"))) }
        assertEquals(AppPasswordException.Kind.WRONG_PHRASE, (e as AppPasswordException).kind)
        assertEquals(1, settings.appPasswordFailures)
    }

    @Test fun biometric_shortcut_opens_with_a_biometric_only_prompt() {
        vaultWithPassword(biometric = true)
        assertTrue(lock.biometricOn())
        systemPrompts.clear(); bioPrompts.clear()
        val v = open()
        assertArrayEquals(byteArrayOf(9, 9), v.slots.read(Slot.INSTALL_ID))
        v.close()
        assertTrue("never the screen-lock prompt", systemPrompts.isEmpty())
        assertEquals(1, bioPrompts.size)
    }

    @Test fun changed_biometrics_remove_the_shortcut_and_ask_for_the_password() {
        vaultWithPassword(biometric = true)
        bioKey.invalidate()
        assertTrue(thrown { open() } is BiometricChangedException)
        assertFalse(lock.biometricOn())
        assertTrue(thrown { open() } is AppPasswordRequiredException)
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
    }

    @Test fun a_cancelled_biometric_prompt_at_turn_on_leaves_password_only() {
        bioFails = AuthenticationException(13)
        vaultWithPassword(biometric = true)
        assertTrue(lock.isOn())
        assertFalse(lock.biometricOn())
        assertFalse(systemKey.exists())
    }

    @Test fun change_needs_the_current_password() {
        vaultWithPassword()
        val key = open(UnlockCredential.Password(pw("river otter lantern 42"))).let { v -> v.localKey.copyOf().also { v.close() } }
        runBlocking {
            assertTrue(thrown { runBlocking { controller.change(key, pw("not it"), pw("new password 123")) } } is AppPasswordException)
            controller.change(key, pw("river otter lantern 42"), pw("new password 123"))
        }
        open(UnlockCredential.Password(pw("new password 123"))).close()
        assertTrue(thrown { open(UnlockCredential.Password(pw("river otter lantern 42"))) } is AppPasswordException)
    }

    // --- Recovery words kept for Settings (owner 2026-11-27). ---

    private fun passwordKey(password: String = "river otter lantern 42"): ByteArray =
        open(UnlockCredential.Password(pw(password))).let { v -> v.localKey.copyOf().also { v.close() } }

    @Test fun the_words_from_setup_are_kept_sealed_and_shown_only_after_the_password() {
        val phrase = vaultWithPassword()
        assertTrue(lock.files.words.exists())
        // Not stored in the clear, in any layout: no word of the phrase appears in the file (as UTF-8 or UTF-16).
        val stored = lock.files.words.readBytes()
        for (word in phrase.split(" ")) {
            assertFalse("word in the clear", String(stored, Charsets.ISO_8859_1).contains(word))
            assertFalse("word in the clear (UTF-16)", String(stored, Charsets.UTF_16LE).contains(word) || String(stored, Charsets.UTF_16BE).contains(word))
        }
        val key = passwordKey()
        assertTrue(thrown { runBlocking { controller.words(key, pw("wrong")) } } is AppPasswordException)
        assertEquals(1, settings.appPasswordFailures)
        assertEquals(phrase, runBlocking { controller.words(key, pw("river otter lantern 42")) })
        // Another key (another device or vault) cannot open the file.
        assertNull(lock.readWords(ByteArray(32) { 7 }))
    }

    @Test fun no_kept_words_gives_null_and_new_words_replace_the_old_phrase() {
        val old = vaultWithPassword()
        lock.files.words.delete() // a setup from before the words were kept
        val key = passwordKey()
        assertNull(runBlocking { controller.words(key, pw("river otter lantern 42")) })
        assertTrue(thrown { runBlocking { controller.newWords(key, pw("wrong")) } } is AppPasswordException)
        val fresh = runBlocking { controller.newWords(key, pw("river otter lantern 42")) }
        assertNotEquals(old, fresh)
        assertEquals(fresh, runBlocking { controller.words(key, pw("river otter lantern 42")) })
        assertTrue(thrown { open(UnlockCredential.Recovery(old, pw("a fresh new password 7"))) } is AppPasswordException)
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
        open(UnlockCredential.Recovery(fresh, pw("a fresh new password 7"))).close()
    }

    @Test fun changing_the_password_makes_new_words() {
        val old = vaultWithPassword()
        val key = passwordKey()
        runBlocking { controller.change(key, pw("river otter lantern 42"), pw("new password 123")) }
        val fresh = runBlocking { controller.words(key, pw("new password 123")) }
        assertNotNull(fresh)
        assertNotEquals(old, fresh)
        assertTrue(thrown { open(UnlockCredential.Recovery(old, pw("a fresh new password 7"))) } is AppPasswordException)
        open(UnlockCredential.Recovery(fresh!!, pw("a fresh new password 7"))).close()
    }

    @Test fun stale_words_that_no_longer_open_the_record_are_not_shown() {
        vaultWithPassword()
        val key = passwordKey()
        // An interrupted change: the record has a new phrase, the file still the old one.
        lock.write(lock.record().withNewPhrase(key, random).record)
        assertNull(lock.readWords(key))
    }

    @Test fun turning_off_needs_the_password_and_restores_today_s_unlock() {
        vaultWithPassword(biometric = true)
        val key = open(UnlockCredential.Password(pw("river otter lantern 42"))).let { v -> v.localKey.copyOf().also { v.close() } }
        assertTrue(thrown { runBlocking { controller.turnOff(key, pw("wrong"), "off") } } is AppPasswordException)
        assertTrue(lock.isOn())
        runBlocking { controller.turnOff(key, pw("river otter lantern 42"), "off") }
        assertFalse(lock.isOn())
        assertFalse(lock.biometricOn())
        assertTrue(systemKey.exists())
        assertTrue(dirs.wrappedKey.exists())
        systemPrompts.clear()
        val v = open()
        assertEquals(listOf("system"), systemPrompts)
        assertArrayEquals(byteArrayOf(9, 9), v.slots.read(Slot.INSTALL_ID))
        v.close()
    }

    @Test fun an_interrupted_turn_on_is_finished_by_the_next_password_unlock() {
        val v = open()
        val key = v.localKey.copyOf()
        v.close()
        // Crash after the password file was written, before the passcode-capable key was deleted.
        runBlocking { lock.write(controller.prepare(key, pw("river otter lantern 42")).record) }
        assertTrue(systemKey.exists())
        assertTrue(thrown { open() } is AppPasswordRequiredException)
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
        assertFalse(systemKey.exists())
        assertFalse(dirs.wrappedKey.exists())
    }

    @Test fun moving_the_clock_forward_does_not_skip_the_delay() {
        vaultWithPassword()
        repeat(5) { thrown { open(UnlockCredential.Password(pw("wrong password 123"))) } }
        assertEquals(30, lock.waitSeconds())
        clock.now += 86_400   // the date set a day forward, same boot
        assertEquals(30, lock.waitSeconds())
        assertTrue(thrown { open(UnlockCredential.Password(pw("river otter lantern 42"))) } is AppPasswordWaitException)
        boot.elapsed += 30
        assertEquals(0, lock.waitSeconds())
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
    }

    @Test fun after_a_restart_the_wall_clock_decides_the_delay() {
        vaultWithPassword()
        repeat(5) { thrown { open(UnlockCredential.Password(pw("wrong password 123"))) } }
        boot.boot = 8; boot.elapsed = 5
        assertEquals(30, lock.waitSeconds())
        clock.now += 10
        assertEquals(20, lock.waitSeconds())
    }

    @Test fun app_start_removes_the_passcode_key_left_by_an_interrupted_turn_on() {
        val v = open()
        val key = v.localKey.copyOf()
        v.close()
        // Crash after the password file was written, before the passcode-capable key was deleted.
        runBlocking { lock.write(controller.prepare(key, pw("river otter lantern 42")).record) }
        assertTrue(systemKey.exists())
        assertTrue(dirs.wrappedKey.exists())
        controller.finishTurnOn()
        assertFalse(systemKey.exists())
        assertFalse(dirs.wrappedKey.exists())
        assertEquals(listOf("system"), systemPrompts)
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
    }

    @Test fun app_start_keeps_the_passcode_key_while_the_password_is_off() {
        open().close()
        controller.finishTurnOn()
        assertTrue(systemKey.exists())
        assertTrue(dirs.wrappedKey.exists())
    }

    @Test fun erase_removes_the_password_file_and_the_shortcut() {
        vaultWithPassword(biometric = true)
        runBlocking { VaultEraser(dirs, systemKey, settings, appPassword = lock).erase() }
        assertFalse(lock.isOn())
        assertFalse(lock.biometricOn())
        assertFalse(bioKey.exists())
        assertFalse(lock.files.words.exists())
        // The next unlock is a first run with today's prompt.
        open().close()
        assertTrue(systemKey.exists())
    }

    // --- The one-time master password setup (existing installs): the old unlock must survive every failure. ---

    /** The key of a vault opened the old way, with one secret in it. */
    private fun oldWayKey(): ByteArray {
        val v = open()
        v.slots.write(Slot.INSTALL_ID, byteArrayOf(9, 9))
        return v.localKey.copyOf().also { v.close() }
    }

    private fun assertOldUnlockWorks() {
        assertFalse(lock.isOn())
        assertTrue("passcode-capable key kept", systemKey.exists())
        assertTrue("vault-key.bin kept", dirs.wrappedKey.exists())
        systemPrompts.clear()
        val v = open()
        assertEquals(listOf("system"), systemPrompts)
        assertArrayEquals(byteArrayOf(9, 9), v.slots.read(Slot.INSTALL_ID))
        v.close()
    }

    @Test fun setup_killed_after_the_password_was_typed_keeps_the_old_unlock() {
        val key = oldWayKey()
        // Step 1 ran (the record was made and checked in memory), then the app was killed before the phrase confirm.
        val created = runBlocking { controller.prepare(key, pw("river otter lantern 42")) }
        assertEquals(24, created.phrase.split(" ").size)
        controller.finishTurnOn()   // the next app start
        assertOldUnlockWorks()
    }

    @Test fun setup_killed_after_the_password_file_was_written_finishes_with_the_password() {
        val key = oldWayKey()
        // commit() wrote and checked the file, then the app was killed before the old key was deleted.
        runBlocking { lock.write(controller.prepare(key, pw("river otter lantern 42")).record) }
        controller.finishTurnOn()   // the next app start
        assertTrue(lock.isOn())
        assertFalse(systemKey.exists())
        assertFalse(dirs.wrappedKey.exists())
        val v = open(UnlockCredential.Password(pw("river otter lantern 42")))
        assertArrayEquals(byteArrayOf(9, 9), v.slots.read(Slot.INSTALL_ID))
        v.close()
    }

    @Test fun a_wrong_phrase_confirm_writes_nothing_and_keeps_the_old_unlock() {
        val key = oldWayKey()
        val created = runBlocking { controller.prepare(key, pw("river otter lantern 42")) }
        val words = created.phrase.split(" ")
        val positions = listOf(0, 5, 23)
        val wrong = listOf(words[0], words[5] + "x", words[23])
        // The setup screen calls commit only when the words match.
        assertFalse(app.localgatekeys.android.settings.AppPasswordText.confirms(created.phrase, positions, wrong))
        assertOldUnlockWorks()
        assertTrue(app.localgatekeys.android.settings.AppPasswordText.confirms(created.phrase, positions, positions.map { words[it] }))
    }

    @Test fun a_password_file_that_does_not_open_this_vault_is_removed_and_the_old_unlock_stays() {
        val key = oldWayKey()
        // A record for some other key: the read-back check after the write must refuse it.
        val other = runBlocking { controller.prepare(random.bytes(32), pw("river otter lantern 42")) }
        assertTrue(thrown { runBlocking { controller.commit(other, key, biometric = false) } } is MasterPasswordCheckException)
        assertOldUnlockWorks()
    }

    @Test fun the_shortcut_after_setup_turns_on_and_a_cancel_leaves_the_password() {
        val key = oldWayKey()
        runBlocking { controller.commit(controller.prepare(key, pw("river otter lantern 42")), key, biometric = false) }
        assertFalse(lock.biometricOn())
        // A cancelled prompt: the shortcut stays off, the password stays set.
        bioFails = AuthenticationException(13)
        thrown { runBlocking { controller.setBiometric(key, true) } }
        assertTrue(lock.isOn())
        assertFalse(lock.biometricOn())
        // Accepted: on, and it opens the vault.
        bioFails = null
        runBlocking { controller.setBiometric(key, true) }
        assertTrue(lock.biometricOn())
        bioPrompts.clear()
        open().close()
        assertEquals(1, bioPrompts.size)
    }

    private fun openNewInstall(): UnlockedVault = runBlocking {
        VaultOpener(dirs, systemKey, random, null, cryptoBound = true, appPassword = lock, newVaultNeedsPassword = true)
            .open(authenticate = { c -> systemPrompts += "system"; c })
    }

    @Test fun a_new_install_opens_for_setup_with_no_prompt_and_no_key_on_disk() {
        val v = openNewInstall()
        assertTrue("no fingerprint or screen-lock prompt", systemPrompts.isEmpty())
        assertFalse("no Keystore key", systemKey.exists())
        assertFalse("no vault-key.bin", dirs.wrappedKey.exists())
        v.slots.write(Slot.INSTALL_ID, byteArrayOf(4))
        v.close()
        // Setup left before the password was set: the next start is a first run again, still with no prompt.
        val again = openNewInstall()
        assertTrue(systemPrompts.isEmpty())
        assertEquals(null, again.slots.read(Slot.INSTALL_ID))
        again.close()
    }

    @Test fun a_new_install_set_up_opens_with_the_master_password_only() {
        val v = openNewInstall()
        v.slots.write(Slot.INSTALL_ID, byteArrayOf(9, 9))
        val key = v.localKey.copyOf()
        runBlocking { controller.commit(controller.prepare(key, pw("river otter lantern 42")), key, biometric = false) }
        key.fill(0)
        v.close()
        assertTrue(lock.isOn())
        assertFalse(systemKey.exists())
        assertTrue(thrown { openNewInstall() } is AppPasswordRequiredException)
        assertTrue(systemPrompts.isEmpty())
        val opened = open(UnlockCredential.Password(pw("river otter lantern 42")))
        assertArrayEquals(byteArrayOf(9, 9), opened.slots.read(Slot.INSTALL_ID))
        opened.close()
    }

    @Test fun a_new_install_killed_after_the_password_file_opens_with_the_password() {
        val v = openNewInstall()
        val key = v.localKey.copyOf()
        runBlocking { lock.write(controller.prepare(key, pw("river otter lantern 42")).record) }
        key.fill(0)
        v.close()
        controller.finishTurnOn()   // the next app start
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
        assertTrue(systemPrompts.isEmpty())
    }

    @Test fun an_existing_password_and_its_shortcut_are_left_as_they_are() {
        vaultWithPassword(biometric = false)
        controller.finishTurnOn()   // the update's first start
        assertTrue(lock.isOn())
        assertFalse("shortcut stays off", lock.biometricOn())
        open(UnlockCredential.Password(pw("river otter lantern 42"))).close()
    }
}

/** The setup screen's rules: three distinct word positions, the typed words checked. */
class AppPasswordTextTest {
    @Test fun confirm_positions_and_words() {
        repeat(50) {
            val p = app.localgatekeys.android.settings.AppPasswordText.confirmPositions(SystemRandomSource())
            assertEquals(3, p.toSet().size)
            assertTrue(p.all { it in 0..23 })
            assertEquals(p.sorted(), p)
        }
        val phrase = (0 until 24).joinToString(" ") { "w$it" }
        assertTrue(app.localgatekeys.android.settings.AppPasswordText.confirms(phrase, listOf(0, 5, 23), listOf("w0", " W5 ", "w23")))
        assertFalse(app.localgatekeys.android.settings.AppPasswordText.confirms(phrase, listOf(0, 5, 23), listOf("w0", "w6", "w23")))
    }
}

/** The lock model in password mode: no screen-lock prompt, the password field instead. */
class AppPasswordLockModelTest {
    private val clock = TestClock(1000)
    private val settings = AppSettings(MemoryStore())

    private class CredentialUnlocker(val inner: FakeUnlocker = FakeUnlocker()) : Unlocker by inner {
        val credentials = mutableListOf<String>()
        var failWith: Exception? = null
        override suspend fun unlock(reason: String, credential: UnlockCredential): UnlockedVault {
            credentials += credential.toString()
            failWith?.let { throw it }
            return inner.unlock(reason)
        }
    }

    private fun model(u: Unlocker, bio: Boolean) = AppLockModel(
        u, clock, ManualScheduler(clock), settings, null, FakeEraser(),
        passwordOn = { true }, biometricShortcut = { bio },
        t = EnglishTxt(),
    )

    @Test fun password_on_without_shortcut_never_prompts() = runBlocking {
        val u = CredentialUnlocker()
        val m = model(u, bio = false)
        m.sceneBecameActive()
        assertEquals(0, u.inner.unlockCalls)
        assertTrue(m.needsPassword.value)
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
        m.unlockWithPassword("secret words")
        assertEquals(listOf("Password"), u.credentials)
        assertEquals(AppLockModel.State.UNLOCKED, m.state.value)
        assertFalse(m.needsPassword.value)
    }

    @Test fun cancelled_shortcut_shows_the_password_field() = runBlocking {
        val u = CredentialUnlocker()
        u.inner.succeed = false
        u.inner.error = AuthenticationException(androidx.biometric.BiometricPrompt.ERROR_NEGATIVE_BUTTON)
        val m = model(u, bio = true)
        m.unlock()
        assertEquals(1, u.inner.unlockCalls)
        assertTrue(m.needsPassword.value)
        assertEquals(null, m.errorMessage.value)
    }

    @Test fun wrong_password_and_delay_messages() = runBlocking {
        val u = CredentialUnlocker()
        val m = model(u, bio = false)
        u.failWith = AppPasswordException(AppPasswordException.Kind.WRONG_PASSWORD)
        m.unlockWithPassword("nope")
        assertEquals(EnglishTxt().s(AppLockModel.WRONG_PASSWORD_MESSAGE), m.errorMessage.value)
        u.failWith = AppPasswordWaitException(30)
        m.unlockWithPassword("nope")
        assertEquals("Too many wrong tries. Try again in 30 seconds.", m.errorMessage.value)
        assertFalse(m.offersStartFresh.value)
        u.failWith = AppPasswordException(AppPasswordException.Kind.MALFORMED)
        m.unlockWithPassword("any")
        assertEquals(EnglishTxt().s(AppLockModel.MALFORMED_MESSAGE), m.errorMessage.value)
        assertFalse(EnglishTxt().s(AppLockModel.MALFORMED_MESSAGE).contains("Use your recovery phrase"))
        assertTrue(EnglishTxt().s(AppLockModel.MALFORMED_MESSAGE).contains("Start fresh"))
        assertTrue(m.offersStartFresh.value)
        u.failWith = null
        m.recover("phrase", "new password")
        assertEquals(listOf("Password", "Password", "Password", "Recovery"), u.credentials)
        assertEquals(AppLockModel.State.UNLOCKED, m.state.value)
    }
}

/** The lock model while the master password is required: no vault is served until it is set. */
class MasterPasswordSetupModelTest {
    private val clock = TestClock(1000)
    private val settings = AppSettings(MemoryStore())
    private val scheduler = ManualScheduler(clock)
    private var passwordSet = false
    private var shortcut = false

    /** The screen-off seam: [fire] is the screen turning off. */
    private class ScreenOff : ScreenOffWatching {
        var onOff: (() -> Unit)? = null
        override fun start(onScreenOff: () -> Unit) { onOff = onScreenOff }
        override fun stop() { onOff = null }
        fun fire() = onOff?.invoke()
    }

    private val screenOff = ScreenOff()

    private fun model(u: Unlocker) = AppLockModel(
        u, clock, scheduler, settings, null, FakeEraser(),
        screenOff = screenOff,
        passwordOn = { passwordSet }, biometricShortcut = { shortcut },
        t = EnglishTxt(),
        masterPasswordRequired = { true },
    )

    private fun inSetup(u: FakeUnlocker): AppLockModel = runBlocking {
        val m = model(u)
        m.sceneBecameActive()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        m
    }

    // Gap fix 2026-11-18: printing the emergency kit during setup must not lock it (a new phrase would replace the
    // printed one). One trip, SETUP only, capped, and a screen-off still locks.

    @Test fun printing_the_kit_during_setup_does_not_lock_even_with_immediately() = runBlocking {
        assertEquals(AutoLockDelay.IMMEDIATELY, settings.autoLockDelay)
        val u = FakeUnlocker()
        val m = inSetup(u)
        m.willPrintSetupKit()
        m.didEnterBackground()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        clock.now += 300
        m.sceneBecameActive()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        assertEquals("no new prompt", 1, u.unlockCalls)
        assertTrue(m.setupVault.value != null)
        // One trip only: the next one locks as usual.
        m.didEnterBackground()
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
    }

    @Test fun printing_the_kit_ignores_the_other_delays_and_the_idle_limit() = runBlocking {
        settings.autoLockDelay = AutoLockDelay.ONE_MINUTE
        settings.idleLock = IdleLock.ONE_MINUTE
        val u = FakeUnlocker()
        val m = inSetup(u)
        m.willPrintSetupKit()
        m.didEnterBackground()
        scheduler.advance(400) // the idle timer fires while printing
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        m.sceneBecameActive()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        // Back on the screen the idle limit counts again from the return.
        scheduler.advance(61)
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
    }

    @Test fun printing_the_kit_is_capped() = runBlocking {
        settings.idleLock = IdleLock.NEVER
        val u = FakeUnlocker()
        val m = inSetup(u)
        m.willPrintSetupKit()
        m.didEnterBackground()
        scheduler.advance(AppLockModel.SETUP_PRINT_LIMIT_SECONDS - 1)
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        scheduler.advance(1)
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
        assertEquals(null, m.setupVault.value)
        assertEquals(null, screenOff.onOff)
    }

    @Test fun printing_the_kit_past_the_cap_while_asleep_locks_on_return() = runBlocking {
        settings.idleLock = IdleLock.NEVER
        val u = FakeUnlocker()
        val m = inSetup(u)
        m.willPrintSetupKit()
        m.didEnterBackground()
        clock.now += AppLockModel.SETUP_PRINT_LIMIT_SECONDS + 1 // no timer ran
        m.sceneBecameActive()
        assertEquals(1, u.lockCalls)
        assertEquals("prompted again: setup starts over", 2, u.unlockCalls)
    }

    @Test fun the_screen_turning_off_while_printing_the_kit_locks() = runBlocking {
        val u = FakeUnlocker()
        val m = inSetup(u)
        m.willPrintSetupKit()
        m.didEnterBackground()
        screenOff.fire()
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
        assertEquals(null, m.setupVault.value)
    }

    @Test fun the_print_allowance_is_for_setup_only() = runBlocking {
        passwordSet = true
        val u = FakeUnlocker()
        val m = model(u)
        m.unlockWithPassword("whatever") // the fake opens anything
        assertEquals(AppLockModel.State.UNLOCKED, m.state.value)
        m.willPrintSetupKit()
        m.didEnterBackground()
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
    }

    @Test fun a_print_screen_that_never_left_the_app_does_not_cover_a_later_trip() = runBlocking {
        val u = FakeUnlocker()
        val m = inSetup(u)
        m.willPrintSetupKit()
        m.setupPrintPageLeft() // the phrase page went away without a trip
        m.didEnterBackground()
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
    }

    @Test fun without_a_master_password_the_old_unlock_opens_only_the_setup_screen() = runBlocking {
        val u = FakeUnlocker()
        val m = model(u)
        assertTrue(m.setupPending())
        m.unlock()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        assertEquals(null, m.vault.value)
        assertEquals(null, m.store)
        assertTrue(m.setupVault.value != null)
        assertTrue("sheets say open the app", m.sheetDefersToApp())
        // Not set yet: nothing opens (fail closed).
        m.masterPasswordSet()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        assertEquals(null, m.vault.value)
        // Set and checked: the held vault opens.
        passwordSet = true
        m.masterPasswordSet()
        assertEquals(AppLockModel.State.UNLOCKED, m.state.value)
        assertTrue(m.vault.value != null)
        assertEquals(null, m.setupVault.value)
        assertFalse(m.setupPending())
        assertFalse(m.sheetDefersToApp())
    }

    @Test fun setup_left_half_way_locks_and_the_next_start_asks_again() = runBlocking {
        val u = FakeUnlocker()
        val m = model(u)
        m.unlock()
        assertEquals(AppLockModel.State.SETUP, m.state.value)
        // Auto-lock (or the app going away) during setup drops the held vault.
        m.lock()
        assertEquals(AppLockModel.State.LOCKED, m.state.value)
        assertEquals(null, m.setupVault.value)
        assertEquals(1, u.lockCalls)
        // The next start (a new model, as after the app was killed): the old prompt, then setup again.
        val next = model(u)
        next.sceneBecameActive()
        assertEquals(2, u.unlockCalls)
        assertFalse(next.needsPassword.value)
        assertEquals(AppLockModel.State.SETUP, next.state.value)
    }

    @Test fun an_existing_master_password_never_sees_the_setup_screen() = runBlocking {
        passwordSet = true
        shortcut = true
        val u = FakeUnlocker()
        val m = model(u)
        assertFalse(m.setupPending())
        m.unlock()   // the shortcut prompt, as before the update
        assertEquals(AppLockModel.State.UNLOCKED, m.state.value)
        assertEquals(null, m.setupVault.value)
        assertTrue(shortcut)
        m.lock()
        shortcut = false
        val next = model(u)
        next.sceneBecameActive()
        assertTrue("no prompt: the password field", next.needsPassword.value)
        assertEquals(AppLockModel.State.LOCKED, next.state.value)
        assertEquals(1, u.unlockCalls)
    }
}
