package app.localgatekeys.android.editor

import java.net.IDN

/**
 * Audit M6: a website address with letters outside A to Z (`bücher.example`) is not saved as typed; the editor offers
 * the form browsers use (`xn--bcher-kva.example`) and the user taps "Use this address". It is never converted silently,
 * so a look-alike address stays visible as what it really is.
 */
object IdnSuggestion {
    /** [input] with its host in ASCII form, or null when there is nothing to convert or it cannot be converted. */
    fun suggest(input: String): String? {
        val text = input.trim()
        if (text.isEmpty() || text.all { it.code < 128 }) return null
        val hostStart = text.indexOf("://").let { if (it >= 0) it + 3 else 0 }
        var hostEnd = text.length
        for (i in hostStart until text.length) {
            if (text[i] == '/' || text[i] == '?' || text[i] == '#') { hostEnd = i; break }
        }
        val authority = text.substring(hostStart, hostEnd)
        if (authority.contains('@') || authority.startsWith("[")) return null
        val colon = authority.lastIndexOf(':')
        val host = if (colon >= 0) authority.substring(0, colon) else authority
        val port = if (colon >= 0) authority.substring(colon) else ""
        val prefix = text.substring(0, hostStart)
        val rest = text.substring(hostEnd)
        if (host.isEmpty() || (prefix + port + rest).any { it.code >= 128 }) return null
        val ascii = try {
            IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (ascii.isEmpty() || ascii.any { it.code >= 128 }) return null
        return prefix + ascii.lowercase() + port + rest
    }
}
