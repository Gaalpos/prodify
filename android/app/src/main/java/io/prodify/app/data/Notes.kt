package io.prodify.app.data

// Note properties (YAML front matter, Obsidian style): spec/FORMATS.md#notes-and-properties.
// Reference: parseFM, readNote, writeNote and yv in src/app.js.

/** A property value: text, or a list of texts (tags, categories, aliases and any `key:` + `  - item` list). */
sealed interface Prop {
    data class Text(val value: String) : Prop
    data class Items(val values: List<String>) : Prop
}

/** A note as the app sees it: properties in file order, and the body after the front matter. */
data class Note(val properties: LinkedHashMap<String, Prop>, val body: String)

object FrontMatter {
    private val BLOCK = Regex("""^---\n(?:([\s\S]*?)\n)?---[ \t]*(?:\n|$)""")
    private val ITEM = Regex("""^\s*-(?:\s+(.*))?$""")
    private val KEY = Regex("""^([^\s#:-][^:]*):(?:\s+(.*))?$""")
    private val LIST_PROPS = setOf("tags", "categories", "aliases")

    /** A raw value: null when empty. */
    private sealed interface Raw {
        data class V(val v: String?) : Raw
        data class L(val items: MutableList<String>) : Raw
    }

    private fun unquote(raw: String): String {
        val v = raw.trim()
        if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) return Json.parseString(v) ?: v.substring(1, v.length - 1)
        if (v.length >= 2 && v.startsWith('\'') && v.endsWith('\'')) return v.substring(1, v.length - 1).replace("''", "'")
        return v
    }

    /** Splits front matter from the body. Values are exactly as parseFM gives them. */
    private fun parseRaw(s: String): Pair<LinkedHashMap<String, Raw>, String> {
        val m = BLOCK.find(s) ?: return LinkedHashMap<String, Raw>() to s
        val fm = LinkedHashMap<String, Raw>()
        var cur: String? = null
        for (l in m.groups[1]?.value.orEmpty().split('\n')) {
            val item = if (cur != null) ITEM.find(l) else null
            if (item != null) {
                val key = cur!!
                val list = (fm[key] as? Raw.L) ?: Raw.L(mutableListOf()).also { fm[key] = it }
                val x = item.groupValues[1]
                if (x.isNotBlank()) list.items += unquote(x)
                continue
            }
            val kv = KEY.find(l) ?: continue
            val key = kv.groupValues[1].trim()
            cur = key
            val v = kv.groupValues[2].trim()
            if (v == "" || v == "null" || v == "~") {
                fm[key] = Raw.V(null)
            } else if (v.startsWith('[') && v.endsWith(']') && !(v.startsWith("[[") && v.endsWith("]]"))) {
                fm[key] = Raw.L(v.substring(1, v.length - 1).split(',').map(::unquote).filter { it.isNotEmpty() }.toMutableList())
                cur = null
            } else {
                fm[key] = Raw.V(unquote(v))
                cur = null
            }
        }
        return fm to s.substring(m.range.last + 1)
    }

    private fun categoryName(c: String) = c.removePrefix("[[").removeSuffix("]]").split('|')[0].trim()

    fun read(text: String): Note {
        val (fm, body) = parseRaw(text)
        val out = LinkedHashMap<String, Prop>()
        for ((k, raw) in fm) {
            out[k] = if (k in LIST_PROPS) {
                val items = when (raw) {
                    is Raw.L -> raw.items
                    is Raw.V -> if (raw.v.isNullOrEmpty()) emptyList() else listOf(raw.v)
                }
                Prop.Items(if (k == "categories") items.map(::categoryName).filter { it.isNotEmpty() } else items)
            } else when (raw) {
                is Raw.L -> Prop.Items(raw.items)
                is Raw.V -> Prop.Text(raw.v ?: "")
            }
        }
        return Note(out, body)
    }

    private val NEEDS_QUOTES = Regex("""^[\[\]{}"'!&*>|%@`#,?:-]|: | #|^\s|\s$|^(null|~|yes|no)$""", RegexOption.IGNORE_CASE)
    private val PLACEHOLDER = Regex("""^\{\{[^{}]+\}\}$""")

    fun yamlValue(v: String): String {
        if (v == "" || PLACEHOLDER.matches(v) || v == "true" || v == "false") return v
        return if (NEEDS_QUOTES.containsMatchIn(v)) Json.quote(v) else v
    }

    fun write(note: Note): String {
        if (note.properties.isEmpty()) return note.body
        val lines = note.properties.map { (k, p) ->
            when (p) {
                is Prop.Items -> {
                    val items = if (k == "categories") p.values.map { "[[$it]]" } else p.values
                    if (items.isEmpty()) "$k:" else "$k:\n" + items.joinToString("\n") { "  - ${yamlValue(it)}" }
                }
                is Prop.Text -> yamlValue(p.value).let { if (it.isEmpty()) "$k:" else "$k: $it" }
            }
        }
        return "---\n" + lines.joinToString("\n") + "\n---\n" + note.body
    }
}

/** The small part of JSON that property values need: one string literal in and out, the way JSON.stringify writes it. */
object Json {
    fun quote(s: String): String = buildString {
        append('"')
        for (c in s) when {
            c == '"' -> append("\\\"")
            c == '\\' -> append("\\\\")
            c == '\n' -> append("\\n")
            c == '\r' -> append("\\r")
            c == '\t' -> append("\\t")
            c == '\b' -> append("\\b")
            c == '\u000C' -> append("\\f")
            c < ' ' -> append("\\u%04x".format(c.code))
            else -> append(c)
        }
        append('"')
    }

    /** A JSON string literal's value, or null if it isn't valid JSON. */
    fun parseString(lit: String): String? {
        if (lit.length < 2 || lit[0] != '"' || lit[lit.length - 1] != '"') return null
        val sb = StringBuilder()
        var i = 1
        while (i < lit.length - 1) {
            val c = lit[i]
            if (c == '"' || c < ' ') return null
            if (c != '\\') { sb.append(c); i++; continue }
            if (i + 1 >= lit.length - 1) return null
            when (val e = lit[i + 1]) {
                '"', '\\', '/' -> sb.append(e)
                'b' -> sb.append('\b')
                'f' -> sb.append('\u000C')
                'n' -> sb.append('\n')
                'r' -> sb.append('\r')
                't' -> sb.append('\t')
                'u' -> {
                    if (i + 6 > lit.length - 1) return null
                    sb.append(lit.substring(i + 2, i + 6).toIntOrNull(16)?.toChar() ?: return null)
                    i += 4
                }
                else -> return null
            }
            i += 2
        }
        return sb.toString()
    }
}
