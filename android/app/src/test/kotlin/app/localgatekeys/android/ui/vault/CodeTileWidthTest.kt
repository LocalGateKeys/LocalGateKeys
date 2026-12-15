package app.localgatekeys.android.ui.vault

import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Test

class CodeTileWidthTest {
    @Test fun the_tile_grows_with_a_larger_font_up_to_twice_its_width() {
        assertEquals(160.dp, codeTileWidth(0.85f))
        assertEquals(160.dp, codeTileWidth(1f))
        assertEquals(240.dp, codeTileWidth(1.5f))
        assertEquals(320.dp, codeTileWidth(2f))
        assertEquals(320.dp, codeTileWidth(3f))
    }
}
