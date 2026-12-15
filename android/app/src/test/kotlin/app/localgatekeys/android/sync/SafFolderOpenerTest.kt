package app.localgatekeys.android.sync

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which persisted grants the sync folder cleanup ([SafFolderOpener.keepOnlyAll]) gives back. */
class SafFolderOpenerTest {
    private val folder = "content://com.android.externalstorage.documents/tree/primary%3ASync"
    private val other = "content://com.android.externalstorage.documents/tree/primary%3AOld"
    private val heir = "content://com.android.externalstorage.documents/tree/primary%3AHeir"
    private val keyFile = "content://com.android.providers.downloads.documents/document/42"

    @Test
    fun an_old_sync_folder_is_released_and_the_kept_ones_stay() {
        assertTrue(SafFolderOpener.releases(other, read = true, write = true, keep = setOf(folder), also = setOf(heir)))
        assertFalse(SafFolderOpener.releases(folder, read = true, write = true, keep = setOf(folder), also = setOf(heir)))
        assertFalse(SafFolderOpener.releases(heir, read = true, write = true, keep = setOf(folder), also = setOf(heir)))
    }

    @Test
    fun the_unlock_key_files_read_only_grant_is_never_released() {
        assertFalse(SafFolderOpener.releases(keyFile, read = true, write = false, keep = emptySet(), also = emptySet()))
        assertFalse(SafFolderOpener.releases(keyFile, read = true, write = false, keep = setOf(folder), also = setOf(heir)))
    }
}
