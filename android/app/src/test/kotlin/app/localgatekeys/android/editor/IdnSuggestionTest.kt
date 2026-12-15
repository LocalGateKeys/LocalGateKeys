package app.localgatekeys.android.editor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class IdnSuggestionTest {
    @Test fun converts_the_host_and_keeps_the_rest() {
        assertEquals("https://xn--bcher-kva.example", IdnSuggestion.suggest("https://bücher.example"))
        assertEquals("xn--bcher-kva.example/login?a=1", IdnSuggestion.suggest(" bücher.example/login?a=1 "))
        assertEquals("https://xn--bcher-kva.example:8443/x", IdnSuggestion.suggest("https://Bücher.example:8443/x"))
    }

    @Test fun nothing_to_offer() {
        assertNull(IdnSuggestion.suggest("https://example.com"))
        assertNull(IdnSuggestion.suggest(""))
        assertNull(IdnSuggestion.suggest("https://user@bücher.example"))
        assertNull(IdnSuggestion.suggest("https://bücher.example/päth"))
    }
}
