package io.prodify.app.data

// Lists, projects, habits and mood check-ins: spec/FORMATS.md.
// Reference: getList/putList, parseP/putP, parseH/putH and moodsRead/moodsWrite in src/app.js.

// ---------- lists ----------

data class TaskList(
    val id: String,
    val name: String,
    val symbol: String,
    val emoji: String,
    val color: String,
    val pinned: String,
    val order: String,
    /** Any other properties in the file (columns, …), kept as they are. */
    val extra: LinkedHashMap<String, Prop> = LinkedHashMap(),
)

object Lists {
    val SMART = listOf("today", "all", "completed")
    private val DEFAULTS = mapOf(
        "today" to listOf("Today", "calendar-check", "📅", "#4a8fd9", "true", "1"),
        "all" to listOf("All", "tray", "📥", "#7a8794", "true", "2"),
        "completed" to listOf("Completed", "check-circle", "✅", "#5fa57f", "false", "3"),
    )
    private val COLOR = Regex("^#[0-9a-fA-F]{3,8}$")

    fun path(id: String) = "lists/$id.md"

    fun read(id: String, text: String?): TaskList {
        val d = DEFAULTS[id] ?: listOf(id, "list-bullets", "📋", "#6f7fb0", "false", "99")
        val props = text?.let { FrontMatter.read(it).properties } ?: LinkedHashMap()
        fun s(key: String, def: String): String = when (val p = props[key]) {
            null -> def
            is Prop.Text -> p.value
            is Prop.Items -> p.values.joinToString(",")
        }
        val known = setOf("name", "symbol", "emoji", "color", "pinned", "order")
        val color = s("color", d[3])
        return TaskList(
            id = id, name = s("name", d[0]), symbol = s("symbol", d[1]), emoji = s("emoji", d[2]),
            color = if (COLOR.matches(color)) color else "#6f7fb0",
            pinned = s("pinned", d[4]), order = s("order", d[5]),
            extra = LinkedHashMap(props.filterKeys { it !in known }),
        )
    }

    /** As putList writes it: the six fields, then columns when set. (Other properties are not written by app.js.) */
    fun write(l: TaskList): String {
        val p = linkedMapOf<String, Prop>(
            "name" to Prop.Text(l.name), "symbol" to Prop.Text(l.symbol), "emoji" to Prop.Text(l.emoji),
            "color" to Prop.Text(l.color), "pinned" to Prop.Text(l.pinned), "order" to Prop.Text(l.order),
        )
        when (val c = l.extra["columns"]) {
            is Prop.Text -> if (c.value.isNotEmpty()) p["columns"] = c
            is Prop.Items -> if (c.values.isNotEmpty()) p["columns"] = Prop.Text(c.values.joinToString(","))
            null -> {}
        }
        return FrontMatter.write(Note(p, ""))
    }
}

// ---------- projects ----------

data class Milestone(val done: Boolean, val date: String, val title: String)
data class ProjectFile(val kind: String, val title: String, val url: String, val attachment: String)

data class Project(
    val id: String,
    val name: String,
    val status: String,
    val created: String,
    val color: String = "",
    val symbol: String = "",
    val emoji: String = "",
    val description: String = "",
    val notes: List<String> = emptyList(),
    val milestones: List<Milestone> = emptyList(),
    val files: List<ProjectFile> = emptyList(),
)

/** A front matter field read line by line (`^name: (.*)$`), the way parseP and parseH read theirs. */
internal fun lineField(text: String, name: String, spaceRequired: Boolean): String {
    val sep = if (spaceRequired) ": " else ":[ \\t]*"
    return Regex("^" + Regex.escape(name) + sep + "(.*)$", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)?.trim() ?: ""
}

object Projects {
    fun path(id: String) = "projects/$id.md"

    private val FM = Regex("""^---[\s\S]*?---\n?""")
    private val NOTE = Regex("""^- ((?:notes|archive)/.+\.md)\s*$""")
    private val MILESTONE = Regex("""^- \[([ xX])\] (\d{4}-\d{2}-\d{2}): (.+)$""")
    private val FILE = Regex("""^- (!?)\[([^\]]*)\]\(([^)\s]+)\)\s*$""")
    private val ATTACHMENT = Regex("""attachments/([^)\s]+)$""")

    /** A new project's id from its name. */
    fun slug(name: String): String =
        name.lowercase().replace(Regex("""[^\p{L}\p{N}]+"""), "-").trim('-').ifEmpty { "project" }

    fun read(id: String, text: String, today: String): Project {
        val body = FM.replaceFirst(text, "")
        val notesAt = body.indexOf("## Notes")
        val msAt = body.indexOf("## Milestones")
        val filesAt = body.indexOf("## Files")
        return Project(
            id = id,
            name = lineField(text, "name", true).ifEmpty { id },
            status = lineField(text, "status", true).ifEmpty { "active" },
            created = lineField(text, "created", true).ifEmpty { today },
            color = lineField(text, "color", true),
            symbol = lineField(text, "symbol", true),
            emoji = lineField(text, "emoji", true),
            description = (if (notesAt < 0) body else body.substring(0, notesAt)).trim(),
            notes = if (notesAt < 0) emptyList() else body.substring(notesAt).split('\n').mapNotNull { NOTE.find(it)?.groupValues?.get(1) },
            milestones = if (msAt < 0) emptyList() else body.substring(msAt).split('\n').mapNotNull { l ->
                MILESTONE.find(l)?.groupValues?.let { Milestone(it[1] != " ", it[2], it[3].trim()) }
            },
            files = if (filesAt < 0) emptyList() else body.substring(filesAt).split('\n').mapNotNull { l ->
                FILE.find(l)?.groupValues?.let { g ->
                    val att = ATTACHMENT.find(g[3])?.groupValues?.get(1).orEmpty()
                    val kind = when {
                        g[1].isNotEmpty() -> "images"
                        att.isNotEmpty() && att.endsWith(".pdf", ignoreCase = true) -> "pdfs"
                        else -> "links"
                    }
                    ProjectFile(kind, g[2], if (att.isNotEmpty()) "" else g[3], att)
                }
            },
        )
    }

    fun write(p: Project): String = buildString {
        append("---\nname: ${p.name}\nstatus: ${p.status}\ncreated: ${p.created}\n")
        if (p.color.isNotEmpty()) append("color: ${p.color}\n")
        if (p.symbol.isNotEmpty()) append("symbol: ${p.symbol}\n")
        if (p.emoji.isNotEmpty()) append("emoji: ${p.emoji}\n")
        append("---\n\n")
        if (p.description.isNotEmpty()) append(p.description).append("\n\n")
        append("## Notes\n\n").append(p.notes.joinToString("\n") { "- $it" })
        if (p.notes.isNotEmpty()) append('\n')
        if (p.milestones.isNotEmpty()) {
            append("\n## Milestones\n\n")
            append(p.milestones.sortedBy { it.date }.joinToString("\n") { "- [${if (it.done) 'x' else ' '}] ${it.date}: ${it.title}" })
            append('\n')
        }
        if (p.files.isNotEmpty()) {
            append("\n## Files\n\n")
            append(p.files.joinToString("\n") { f ->
                val title = f.title.replace(Regex("""[\[\]\n]"""), " ").trim()
                val target = if (f.attachment.isNotEmpty()) "../attachments/${f.attachment}" else f.url
                "- ${if (f.kind == "images") "!" else ""}[$title]($target)"
            })
            append('\n')
        }
    }
}

// ---------- habits ----------

data class Habit(
    val id: String,
    val name: String,
    /** yesno or number */
    val kind: String,
    /** daily or weekly */
    val period: String,
    /** healthy, unhealthy or none */
    val health: String,
    val link: String,
    /** atleast or lessthan */
    val goal: String,
    val target: Double,
    val unit: String,
    val symbol: String,
    val emoji: String,
    val after: String,
    val created: String,
    /** Day → value ("yes", "no" or a number), in file order. */
    val log: LinkedHashMap<String, String>,
)

object Habits {
    /** The parts of the app a habit can follow (HLINK in app.js; the fixture habits/links.json checks they match). */
    val LINKS = setOf("meditation", "workouts", "journal", "mood", "question", "focus", "tasks", "water", "sleep")

    fun path(id: String) = "habits/$id.md"
    private val LOG = Regex("""^- (\d{4}-\d{2}-\d{2}): (.+)$""")

    fun read(id: String, text: String, today: String, links: Set<String> = LINKS): Habit {
        fun g(n: String) = lineField(text, n, false)
        val log = LinkedHashMap<String, String>()
        for (l in text.split('\n')) LOG.find(l)?.let { log[it.groupValues[1]] = it.groupValues[2].trim() }
        val health = g("health").let { h ->
            if (h == "healthy" || h == "unhealthy" || h == "none") h else if (g("polarity") == "bad") "unhealthy" else "healthy"
        }
        val link = when {
            g("link") in links -> g("link")
            g("workouts") == "true" -> "workouts"
            g("meditation") == "true" -> "meditation"
            else -> ""
        }
        return Habit(
            id = id, name = g("name").ifEmpty { id },
            kind = if (g("type") == "number") "number" else "yesno",
            period = if (g("period") == "weekly") "weekly" else "daily",
            health = health, link = link,
            goal = if (g("goal") == "lessthan") "lessthan" else "atleast",
            target = Js.parseFloat(g("target")) ?: 0.0,
            unit = g("unit"), symbol = g("symbol"), emoji = g("emoji"), after = g("after"),
            created = g("created").ifEmpty { today }, log = log,
        )
    }

    fun write(h: Habit): String = buildString {
        append("---\nname: ${h.name}\ntype: ${h.kind}\nhealth: ${h.health.ifEmpty { "healthy" }}\n")
        if (h.link.isNotEmpty()) append("link: ${h.link}\n")
        if (h.period == "weekly") append("period: weekly\n")
        if (h.kind == "number" || h.period == "weekly") append("goal: ${h.goal}\ntarget: ${Js.num(h.target)}\n")
        if (h.kind == "number") append("unit: ${h.unit}\n")
        if (h.symbol.isNotEmpty()) append("symbol: ${h.symbol}\n")
        if (h.emoji.isNotEmpty()) append("emoji: ${h.emoji}\n")
        if (h.after.isNotEmpty()) append("after: ${h.after}\n")
        append("created: ${h.created}\n---\n\n## Log\n\n")
        val days = h.log.keys.sorted()
        append(days.joinToString("\n") { "- $it: ${h.log[it]}" })
        if (days.isNotEmpty()) append('\n')
    }
}

// ---------- mood check-ins ----------

data class MoodCheckIn(val date: String, val time: String, val mood: Int, val emotions: List<String>)

object Moods {
    const val PATH = "journal/moods.md"
    private val LINE = Regex("""^- (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}): ([1-5])(?: · (.+))?$""")

    fun parse(text: String): List<MoodCheckIn> = text.split('\n').mapNotNull { l ->
        LINE.find(l)?.groupValues?.let { g ->
            MoodCheckIn(g[1], g[2], g[3].toInt(), if (g[4].isEmpty()) emptyList() else g[4].split(',').map { it.trim() }.filter { it.isNotEmpty() })
        }
    }

    fun write(list: List<MoodCheckIn>): String =
        "# Mood check-ins\n\n" + list.sortedBy { it.date + it.time }.joinToString("\n") { m ->
            "- ${m.date} ${m.time}: ${m.mood}" + if (m.emotions.isNotEmpty()) " · " + m.emotions.joinToString(", ") else ""
        } + if (list.isNotEmpty()) "\n" else ""
}

// ---------- JavaScript number behavior ----------

object Js {
    /** Like JavaScript's parseFloat: the longest leading number, or null for NaN. */
    fun parseFloat(s: String): Double? =
        Regex("""^\s*([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)""").find(s)?.groupValues?.get(1)?.toDoubleOrNull()

    /** A number written the way JavaScript's String(n) writes it (3, not 3.0). */
    fun num(n: Double): String = if (n == Math.rint(n) && !n.isInfinite() && kotlin.math.abs(n) < 1e21) n.toLong().toString() else n.toString()
}
