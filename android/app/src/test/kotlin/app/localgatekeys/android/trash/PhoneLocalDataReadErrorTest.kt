package app.localgatekeys.android.trash

import app.localgatekeys.android.unlock.CountingRandom
import app.localgatekeys.android.unlock.tempDir
import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A local-data file that cannot be read at all (an I/O error) stays where it is and is never saved over. */
class PhoneLocalDataReadErrorTest {
    private val key = ByteArray(32) { (it + 1).toByte() }

    @Test fun an_io_error_keeps_the_file_and_refuses_saves() {
        val dir = tempDir("local-io")
        // A directory in the file's place: exists, but reading it fails with an I/O error.
        val inPlace = File(dir, PhoneLocalData.FILE_NAME).apply { mkdirs() }
        val l = PhoneLocalData(dir, key, CountingRandom(), now = { 1_800_000_000 }, dirSync = {})
        assertEquals(LocalData.EMPTY, l.localData)
        assertFalse("not reset: nothing was read", l.wasReset)
        assertTrue(inPlace.exists())
        assertTrue("never set aside", dir.listFiles().orEmpty().none { it.name.startsWith(PhoneLocalData.BAD_PREFIX) })
        assertThrows(IOException::class.java) { l.commitLocalData(LocalData.EMPTY) }
    }
}
