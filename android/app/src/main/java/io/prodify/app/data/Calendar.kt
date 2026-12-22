package io.prodify.app.data

// events.md and birthdays.md: spec/FORMATS.md#events and #birthdays.
// Reference: events, putEvents, repStr, bdays and bdWrite in src/app.js.

data class Event(
    val date: String,
    val start: String = "",
    val end: String = "",
    val title: String,
    /** "", daily, weekly, monthly or yearly. */
    val repeat: String = "",
    /** Weekly events: every N weeks. */
    val every: Int = 1,
    /** Weekly events: the weekdays it's on, sun = 0 … sat = 6 (empty: its own weekday). */
    val days: List<Int> = emptyList(),
)

data class Birthday(val month: String, val day: String, val name: String, val year: String = "")

object Events {
    const val PATH = "events.md"
    val WEEKDAYS = listOf("sun", "mon", "tue", "wed", "thu", "fri", "sat")

    private val LINE = Regex("""^- (\d{4}-\d{2}-\d{2}): (.*)$""")
    private val TIME = Regex("""^(\d{1,2}:\d{2})(?:\s*[-–]\s*(\d{1,2}:\d{2}))?\s+(.+)$""")
    private val REPEAT = Regex("""\s\(repeat: (daily|weekly|monthly|yearly|every (\d+) weeks)(?: on ([a-z,]+))?\)$""")

    private fun pad5(t: String) = if (t.isEmpty()) "" else t.padStart(5, '0')

    fun parse(text: String): List<Event> = text.split('\n').mapNotNull { line ->
        val m = LINE.find(line) ?: return@mapNotNull null
        var txt = m.groupValues[2]
        var repeat = ""
        var every = 1
        var days = emptyList<Int>()
        REPEAT.find(txt)?.let { r ->
            val n = r.groupValues[2]
            repeat = if (n.isNotEmpty()) "weekly" else r.groupValues[1]
            every = if (n.isNotEmpty()) maxOf(1, n.toInt()) else 1
            days = r.groupValues[3].takeIf { it.isNotEmpty() }?.split(',')?.map { WEEKDAYS.indexOf(it) }?.filter { it >= 0 }
                ?: emptyList()
            txt = txt.dropLast(r.value.length)
        }
        val t = TIME.find(txt)
        Event(
            date = m.groupValues[1],
            start = if (t != null) pad5(t.groupValues[1]) else "",
            end = if (t != null) pad5(t.groupValues[2]) else "",
            title = t?.groupValues?.get(3) ?: txt,
            repeat = repeat, every = every, days = days,
        )
    }

    private fun repeatText(e: Event): String =
        if (e.repeat == "weekly" && (e.every > 1 || e.days.isNotEmpty())) {
            val head = if (e.every > 1) "every ${e.every} weeks" else "weekly"
            // Monday first
            val on = if (e.days.isEmpty()) "" else " on " + e.days.sortedBy { (it + 6) % 7 }.joinToString(",") { WEEKDAYS[it] }
            head + on
        } else e.repeat

    fun write(events: List<Event>): String = buildString {
        append("# Events\n\n")
        for (e in events) {
            append("- ").append(e.date).append(": ")
            if (e.start.isNotEmpty()) append(e.start).append(if (e.end.isNotEmpty()) "-" + e.end else "").append(' ')
            append(e.title)
            if (e.repeat.isNotEmpty()) append(" (repeat: ${repeatText(e)})")
            append('\n')
        }
    }
}

object Birthdays {
    const val PATH = "birthdays.md"
    private val LINE = Regex("""^- (\d{2})-(\d{2}): (.+?)(?: \((\d{4})\))?\s*$""")

    fun parse(text: String): List<Birthday> = text.split('\n').mapNotNull { line ->
        LINE.find(line)?.groupValues?.let { Birthday(it[1], it[2], it[3].trim(), it[4]) }
    }

    fun write(list: List<Birthday>): String =
        "# Birthdays\n\n" + list.sortedBy { it.month + it.day }
            .joinToString("\n") { "- ${it.month}-${it.day}: ${it.name}" + if (it.year.isNotEmpty()) " (${it.year})" else "" } +
            if (list.isNotEmpty()) "\n" else ""
}
