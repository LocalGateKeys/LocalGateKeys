package app.localgatekeys.core.importing

import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import javax.xml.parsers.SAXParserFactory
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.ext.DefaultHandler2

/** Unencrypted KeePass 2 XML export (Windows `load_keepass_xml`). The entry mapping is shared with the KDBX reader. */
internal object KeePassXml {
    fun candidates(data: ByteArray): ImportResult {
        val source = ImportText.bounded(data)
        val root = KeePassTree.parse(source)
        KeePassTree.unprotect(root, null)
        return KeePassTree.records(root)
    }
}

/** A minimal ElementTree: tag, attributes, `.text` (before the first child) and children. toString shows no values. */
internal class XmlNode(val tag: String, val attributes: Map<String, String>) {
    var text: String = ""
    val children = ArrayList<XmlNode>()

    fun find(tag: String): XmlNode? = children.firstOrNull { it.tag == tag }
    fun findAll(tag: String): List<XmlNode> = children.filter { it.tag == tag }

    /** `findtext`: null when there is no such child. */
    fun findText(tag: String): String? = find(tag)?.text

    /** `iter(tag)` in document order (iterative: deep documents cannot overflow the stack). */
    fun iter(tag: String, body: (XmlNode) -> Unit) {
        val stack = ArrayDeque<XmlNode>()
        stack.addLast(this)
        while (stack.isNotEmpty()) {
            val n = stack.removeLast()
            if (n.tag == tag) body(n)
            for (i in n.children.indices.reversed()) stack.addLast(n.children[i])
        }
    }

    override fun toString(): String = "XmlNode($tag, children=${children.size})"
}

/** The KeePass XML document shared by the XML export and the KDBX reader (Windows `_database_from_tree` and friends). */
internal object KeePassTree {
    const val MAX_ELEMENTS = 4_000_000
    val MAX_HISTORY_ENTRIES = 20 * ImportSource.MAX_RECORDS
    const val MAX_PROTECTED_VALUE_BYTES = 1024 * 1024
    const val MAX_PROTECTED_TOTAL_BYTES = 64 * 1024 * 1024
    /** Deeper than any real KeePass group tree; refused so walking the tree cannot overflow the stack. */
    const val MAX_DEPTH = 512
    const val EPOCH_OFFSET = 62_135_596_800L
    private const val DOCTYPE = "Database XML contains a DOCTYPE declaration and was rejected"
    private val STANDARD_KEYS = setOf("Title", "UserName", "Password", "URL", "Notes")
    private val TOTP_KEYS = setOf(
        "otp", "totp seed", "totp settings", "timeotp-secret-base32", "timeotp-secret", "timeotp-secret-hex", "timeotp-length",
        "timeotp-period", "timeotp-algorithm",
    )

    /** A refusal raised inside the SAX callbacks, carried out of the parser as is. */
    private class Stop(val error: ImportException) : SAXException(error.message)

    private class Builder : DefaultHandler2() {
        val stack = ArrayList<XmlNode>()
        var root: XmlNode? = null
        var elements = 0
        var entries = 0
        var historyEntries = 0
        var historyDepth = 0
        /** Whether the open element has had a child yet (text after a child is ElementTree `tail`, not `text`). */
        val sawChild = ArrayList<Boolean>()
        private val text = ArrayList<StringBuilder>()

        override fun startDTD(name: String?, publicId: String?, systemId: String?) = throw Stop(ImportException.malformed(DOCTYPE))

        override fun resolveEntity(name: String?, publicId: String?, baseURI: String?, systemId: String?): InputSource =
            throw Stop(ImportException.malformed(DOCTYPE))

        override fun startElement(uri: String?, localName: String?, qName: String?, attributes: Attributes) {
            elements++
            if (elements > MAX_ELEMENTS) throw Stop(ImportException.malformed("Database XML has too many elements to import"))
            if (stack.size >= MAX_DEPTH) throw Stop(ImportException.malformed("Database XML is nested too deeply to import"))
            val name = qName?.ifEmpty { null } ?: localName ?: ""
            if (name == "History") {
                historyDepth++
            } else if (name == "Entry") {
                if (historyDepth > 0) {
                    historyEntries++
                    if (historyEntries > MAX_HISTORY_ENTRIES) {
                        throw Stop(ImportException.malformed("Database has too many historical entry versions to import"))
                    }
                } else {
                    entries++
                    if (entries > ImportSource.MAX_RECORDS) throw Stop(ImportException(ImportException.Kind.TOO_MANY_ROWS))
                }
            }
            val attrs = LinkedHashMap<String, String>()
            for (i in 0 until attributes.length) attrs[attributes.getQName(i).ifEmpty { attributes.getLocalName(i) }] = attributes.getValue(i)
            val node = XmlNode(name, attrs)
            val parent = stack.lastOrNull()
            if (parent != null) {
                parent.children.add(node)
                sawChild[sawChild.size - 1] = true
            } else {
                root = node
            }
            stack.add(node)
            sawChild.add(false)
            text.add(StringBuilder())
        }

        override fun endElement(uri: String?, localName: String?, qName: String?) {
            val name = qName?.ifEmpty { null } ?: localName ?: ""
            if (name == "History" && historyDepth > 0) historyDepth--
            stack.removeAt(stack.size - 1).text = text.removeAt(text.size - 1).toString()
            sawChild.removeAt(sawChild.size - 1)
        }

        override fun characters(ch: CharArray, start: Int, length: Int) {
            if (stack.isNotEmpty() && !sawChild.last()) text.last().append(ch, start, length)
        }
    }

    private fun contains(data: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || data.size < needle.size) return false
        outer@ for (i in 0..data.size - needle.size) {
            for (j in needle.indices) if (data[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    /** Parses untrusted XML, refusing any DOCTYPE (KeePass never writes one). */
    fun parse(data: ByteArray): XmlNode {
        for (cs in listOf(Charsets.UTF_8, Charsets.UTF_16LE, Charsets.UTF_16BE)) {
            if (contains(data, "<!DOCTYPE".toByteArray(cs))) throw ImportException.malformed(DOCTYPE)
        }
        val builder = Builder()
        try {
            val factory = SAXParserFactory.newInstance()
            factory.isNamespaceAware = false
            factory.isValidating = false
            for ((feature, on) in listOf(
                "http://apache.org/xml/features/disallow-doctype-decl" to true,
                "http://xml.org/sax/features/external-general-entities" to false,
                "http://xml.org/sax/features/external-parameter-entities" to false,
                "http://apache.org/xml/features/nonvalidating/load-external-dtd" to false,
            )) {
                // Not every parser knows every feature (Android's expat-based one); startDTD refuses a DOCTYPE anyway.
                try { factory.setFeature(feature, on) } catch (e: Exception) {}
            }
            val reader = factory.newSAXParser().xmlReader
            reader.contentHandler = builder
            reader.entityResolver = builder
            try { reader.setProperty("http://xml.org/sax/properties/lexical-handler", builder) } catch (e: Exception) {}
            reader.errorHandler = object : org.xml.sax.helpers.DefaultHandler() {
                override fun fatalError(e: org.xml.sax.SAXParseException) = throw e
                override fun error(e: org.xml.sax.SAXParseException) = throw e
            }
            reader.parse(InputSource(ByteArrayInputStream(data)))
        } catch (e: Stop) {
            throw e.error
        } catch (e: SAXException) {
            if (e.message?.contains("DOCTYPE", ignoreCase = true) == true) throw ImportException.malformed(DOCTYPE)
            throw ImportException.malformed("Database XML is malformed")
        } catch (e: ImportException) {
            throw e
        } catch (e: Exception) {
            throw ImportException.malformed("Database XML is malformed")
        }
        val root = builder.root ?: throw ImportException.malformed("Database XML is malformed")
        if (root.tag != "KeePassFile") throw ImportException.malformed("Database XML is not a KeePassFile document")
        return root
    }

    /** Swift `Data(base64Encoded:)`: the standard alphabet with padding, nothing else. */
    fun base64(text: String): ByteArray? {
        if (text.length % 4 != 0) return null
        return try {
            java.util.Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    /**
     * Windows `_unprotect_tree`: protected values decrypted in document order (history included), each bounded and the
     * total held to 64 MiB (4 MiB for the Salsa20 and ARC4 streams). Without a [stream] (XML export) they are plain Base64.
     */
    fun unprotect(root: XmlNode, stream: InnerStream?) {
        var total = 0L
        val budget = if (stream?.isSlow == true) Kdbx.MAX_SLOW_STREAM_TOTAL_BYTES else MAX_PROTECTED_TOTAL_BYTES
        root.iter("Value") { value ->
            if (Py.casefold(value.attributes["Protected"] ?: "") != "true") return@iter
            val text = Py.strip(value.text)
            if (text.isEmpty()) { value.text = ""; return@iter }
            val size = Py.len(text) / 4 * 3
            total += size
            if (size > MAX_PROTECTED_VALUE_BYTES + 3) throw ImportException.malformed("A protected value in this database is too large to import")
            if (total > budget) throw ImportException.malformed("The protected values in this database are too large to import")
            val raw = base64(text) ?: throw ImportException.malformed("Protected value is not valid Base64")
            if (stream == null) {
                value.text = String(raw, Charsets.UTF_8)
                return@iter
            }
            stream.process(raw)
            value.text = try {
                Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString()
            } catch (e: CharacterCodingException) {
                throw ImportException.malformed("Protected value did not decrypt to text")
            } finally {
                raw.fill(0)
            }
        }
    }

    class Entry(val uuid: String, val path: List<String>) {
        val strings = ArrayList<Pair<String, String>>()
        val protected = HashSet<String>()
        var created: Long? = null
        var modified: Long? = null
        var tags: List<String> = emptyList()
        var history = 0
        var binaries = 0
        fun string(key: String): String = strings.firstOrNull { it.first == key }?.second ?: ""
        override fun toString(): String = "Entry(strings=${strings.size})"
    }

    class Group(val uuid: String, val entries: List<Entry>, val groups: List<Group>)

    /** `_parse_time`: Base64 little-endian seconds since 0001-01-01 (KDBX 4) or ISO text. */
    fun time(text: String?): Long? {
        if (text.isNullOrEmpty()) return null
        val s = Py.strip(text)
        if (s.contains(":") || Py.cps(s).drop(1).contains('-'.code)) return ImportTime.parse(s)
        val raw = base64(s) ?: return null
        if (raw.size != 8) return null
        var v = 0L
        for (i in 0 until 8) v = v or ((raw[i].toLong() and 0xFF) shl (8 * i))
        return v - EPOCH_OFFSET
    }

    private fun entry(node: XmlNode, path: List<String>): Entry {
        val e = Entry(Py.strip(node.findText("UUID") ?: ""), path)
        for (s in node.findAll("String")) {
            val key = s.findText("Key") ?: ""
            val valueNode = s.find("Value")
            val value = valueNode?.text ?: ""
            if (valueNode != null && (Py.casefold(valueNode.attributes["Protected"] ?: "") == "true" ||
                    Py.casefold(valueNode.attributes["ProtectInMemory"] ?: "") == "true")
            ) {
                e.protected.add(key)
            }
            val i = e.strings.indexOfFirst { it.first == key }
            if (i >= 0) e.strings[i] = key to value else e.strings.add(key to value)
        }
        node.find("Times")?.let { times ->
            e.created = time(times.findText("CreationTime"))
            e.modified = time(times.findText("LastModificationTime"))
        }
        val tags = node.findText("Tags") ?: ""
        e.tags = tags.split(';', ',').map { Py.strip(it) }.filter { it.isNotEmpty() }
        e.binaries = node.findAll("Binary").size
        e.history = node.find("History")?.findAll("Entry")?.size ?: 0
        return e
    }

    private fun group(node: XmlNode, path: List<String>, isRoot: Boolean): Group {
        val name = Py.strip(node.findText("Name") ?: "")
        val own = if (isRoot) path else path + name
        return Group(
            Py.strip(node.findText("UUID") ?: ""), node.findAll("Entry").map { entry(it, own) },
            node.findAll("Group").map { group(it, own, false) },
        )
    }

    private fun walk(g: Group, bin: String, inBin: Boolean, includeBin: Boolean, out: MutableList<Entry>) {
        val inside = inBin || (bin.isNotEmpty() && g.uuid == bin)
        if (inside && !includeBin) return
        out.addAll(g.entries)
        for (c in g.groups) walk(c, bin, inside, includeBin, out)
    }

    /** `urllib.parse.unquote_plus` (Swift: `removingPercentEncoding`, the text as is when that fails). */
    private fun unquotePlus(s: String): String {
        val spaced = s.replace("+", " ")
        if (!spaced.contains('%')) return spaced
        val out = java.io.ByteArrayOutputStream()
        val b = spaced.toByteArray(Charsets.UTF_8)
        var i = 0
        while (i < b.size) {
            if (b[i] == '%'.code.toByte()) {
                if (i + 2 >= b.size) return spaced
                val h = Character.digit(b[i + 1].toInt(), 16)
                val l = Character.digit(b[i + 2].toInt(), 16)
                if (h < 0 || l < 0) return spaced
                out.write(h * 16 + l)
                i += 3
            } else {
                out.write(b[i].toInt())
                i++
            }
        }
        return try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (e: CharacterCodingException) {
            spaced
        }
    }

    /** `_totp_from_strings`: (otpauth URI, consumed keys). */
    fun totp(strings: List<Pair<String, String>>, title: String): Pair<String, Set<String>> {
        val lowered = HashMap<String, String>()
        for ((k, _) in strings) lowered[Py.casefold(k)] = k
        fun value(k: String): String = strings.lastOrNull { it.first == k }?.second ?: ""
        val consumed = HashSet<String>()
        lowered["otp"]?.takeIf { Py.strip(value(it)).isNotEmpty() }?.let { key ->
            val v = Py.strip(value(key))
            consumed.add(key)
            if (Py.casefold(v).startsWith("otpauth://")) return v to consumed
            if (Py.casefold(v).contains("key=")) {
                val raw = ArrayList<Pair<String, String>>()
                for (part in v.split("&")) {
                    val p = Py.partition(part, '=') ?: continue
                    if (p.second.isEmpty()) continue
                    val name = unquotePlus(p.first)
                    if (raw.none { it.first == name }) raw.add(name to unquotePlus(p.second))
                }
                val params = HashMap<String, String>()
                for ((n, value) in raw) params[Py.casefold(n)] = value
                val secret = params["key"]
                if (!secret.isNullOrEmpty()) {
                    fun number(k: String, d: Long): Long? = params[k].let { if (it == null) d else Py.int(it) }
                    val digits = number("size", 6)
                    val period = number("step", 30)
                    if (digits != null && period != null) {
                        return ImportRules.totpUri(secret, title, digits, period, params["otphashmode"] ?: "SHA1") to consumed
                    }
                }
            }
            return ImportRules.totpUri(v, title) to consumed
        }
        lowered["totp seed"]?.takeIf { Py.strip(value(it)).isNotEmpty() }?.let { key ->
            consumed.add(key)
            var digits = 6L
            var period = 30L
            lowered["totp settings"]?.let { s ->
                consumed.add(s)
                val parts = value(s).split(";")
                val p0 = parts.firstOrNull()?.let { if (Py.strip(it).isEmpty()) "30" else it } ?: "30"
                val p = Py.int(p0)
                if (p != null) {
                    period = p
                    digits = if (parts.size > 1 && Py.isAsciiDigits(Py.strip(parts[1]))) Py.int(parts[1]) ?: 6 else 6
                } else {
                    digits = 6; period = 30
                }
            }
            return ImportRules.totpUri(value(key), title, digits, period) to consumed
        }
        lowered["timeotp-secret-base32"]?.takeIf { Py.strip(value(it)).isNotEmpty() }?.let { key ->
            consumed.add(key)
            var digits = 6L
            var period = 30L
            var algorithm = "SHA1"
            for (name in listOf("timeotp-length", "timeotp-period", "timeotp-algorithm")) {
                val k = lowered[name] ?: continue
                consumed.add(k)
                val v = Py.strip(value(k))
                if (name == "timeotp-length" && Py.isAsciiDigits(v)) digits = v.toLongOrNull() ?: 6
                else if (name == "timeotp-period" && Py.isAsciiDigits(v)) period = v.toLongOrNull() ?: 30
                else if (name == "timeotp-algorithm" && v.isNotEmpty()) algorithm = v.uppercase().replace("HMAC-", "").replace("-", "")
            }
            return ImportRules.totpUri(value(key), title, digits, period, algorithm) to consumed
        }
        for (name in listOf("timeotp-secret", "timeotp-secret-hex")) lowered[name]?.let { consumed.add(it) }
        return "" to consumed
    }

    private fun record(e: Entry, row: Int): ImportRecord {
        val title = e.string("Title")
        val (uri, consumed) = totp(e.strings, title)
        val username = e.string("UserName")
        val password = e.string("Password")
        val url = e.string("URL")
        val notes = e.string("Notes")
        val kind = if (username.isEmpty() && password.isEmpty() && url.isEmpty() && uri.isEmpty() && notes.isNotEmpty()) "note" else "login"
        val r = ImportRecord(
            kind = kind, title = title, notes = notes, folder = e.path.joinToString("/"), created = e.created, modified = e.modified,
            tags = e.tags, row = row,
        )
        r.username = username
        r.password = password
        if (url.isNotEmpty()) r.urls.add(url)
        r.totp = uri
        for ((key, value) in e.strings) {
            if (key in STANDARD_KEYS || key in consumed || Py.casefold(key) in TOTP_KEYS || value.isEmpty()) continue
            r.addField(key, value, e.protected.contains(key))
        }
        return r
    }

    /** `_database_from_tree` + `records_from_database`. */
    fun records(root: XmlNode): ImportResult {
        val meta = HashMap<String, String>()
        for (child in root.find("Meta")?.children ?: emptyList()) {
            if (child.text.isNotEmpty() && child.children.isEmpty()) meta[child.tag] = Py.strip(child.text)
        }
        val rootGroup = root.find("Root")?.find("Group") ?: throw ImportException.malformed("Database XML has no root group")
        val tree = group(rootGroup, emptyList(), true)
        val bin = meta["RecycleBinUUID"] ?: ""
        val live = ArrayList<Entry>()
        val all = ArrayList<Entry>()
        walk(tree, bin, false, false, live)
        walk(tree, bin, false, true, all)
        val records = ArrayList<ImportRecord>()
        var history = 0
        var withFiles = 0
        for ((i, e) in live.withIndex()) {
            ImportRules.checkCount(i + 1)
            history += e.history
            if (e.binaries > 0) withFiles++
            records.add(record(e, i + 1))
        }
        val diagnostics = ArrayList<String>()
        val recycled = all.size - live.size
        if (recycled > 0) diagnostics.add("$recycled entries in the KeePass Recycle Bin were not imported.")
        if (history > 0) diagnostics.add("$history historical entry versions were not imported (only current values are kept).")
        if (withFiles == 1) diagnostics.add("1 entry has attachments that were not imported.")
        else if (withFiles > 1) diagnostics.add("$withFiles entries have attachments that were not imported.")
        return ImportRules.result(records, diagnostics)
    }
}
