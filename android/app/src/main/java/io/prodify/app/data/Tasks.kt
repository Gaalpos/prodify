package io.prodify.app.data

import java.time.DayOfWeek
import java.time.LocalDate

// tasks.md: spec/FORMATS.md#tasks. Reference: parseTasks, taskMd and putTasks in src/app.js.

data class Subtask(val done: Boolean, val title: String)

data class Task(
    val done: Boolean,
    val title: String,
    val due: String = "",
    val remind: String = "",
    val project: String = "",
    val list: String = "",
    val added: String = "",
    val doneOn: String = "",
    /** Board column id; "doing" is the built-in one. Written only while the task is open. */
    val status: String = "",
    val repeat: String = "",
    val priority: String = "",
    val subtasks: List<Subtask> = emptyList(),
)

object Tasks {
    const val PATH = "tasks.md"

    private val TASK = Regex(
        """^- \[([ xX])\] (.*?)""" +
            """(?: \(due: (\d{4}-\d{2}-\d{2})\))?""" +
            """(?: \(remind: (\d{4}-\d{2}-\d{2} \d{2}:\d{2})\))?""" +
            """(?: \(project: ([^)]+)\))?""" +
            """(?: \(list: ([^)]+)\))?""" +
            """(?: \(added: (\d{4}-\d{2}-\d{2})\))?""" +
            """(?: \(done: (\d{4}-\d{2}-\d{2})\))?""" +
            """(?: \(status: ([a-z0-9-]{1,40})\))?""" +
            """(?: \(repeat: (daily|weekdays|weekly|monthly|yearly)\))?""" +
            """(?: \(priority: (high|medium|low)\))?\s*$""",
    )
    private val SUB = Regex("""^\s+- \[([ xX])\] (.*?)\s*$""")

    fun parse(text: String): List<Task> {
        val out = mutableListOf<Task>()
        for (line in text.split('\n')) {
            val m = TASK.find(line)
            if (m != null) {
                val g = m.groupValues
                out += Task(
                    done = g[1] != " ", title = g[2], due = g[3], remind = g[4], project = g[5], list = g[6],
                    added = g[7], doneOn = g[8], status = g[9], repeat = g[10], priority = g[11],
                )
            } else {
                val s = SUB.find(line) ?: continue
                if (out.isEmpty()) continue
                val last = out.removeAt(out.lastIndex)
                out += last.copy(subtasks = last.subtasks + Subtask(s.groupValues[1] != " ", s.groupValues[2]))
            }
        }
        return out
    }

    /**
     * The next due date of a repeating task (repNext). Months and years overflow the way JavaScript dates do:
     * Jan 31 + 1 month is Mar 3, and Feb 29 + 1 year is Mar 1.
     */
    fun nextDate(date: String, repeat: String): String {
        val d = LocalDate.parse(date)
        return when (repeat) {
            "daily" -> d.plusDays(1)
            "weekdays" -> generateSequence(d.plusDays(1)) { it.plusDays(1) }
                .first { it.dayOfWeek != DayOfWeek.SATURDAY && it.dayOfWeek != DayOfWeek.SUNDAY }
            "weekly" -> d.plusDays(7)
            "monthly" -> d.withDayOfMonth(1).plusMonths(1).plusDays(d.dayOfMonth - 1L)
            else -> LocalDate.of(d.year + 1, d.monthValue, 1).plusDays(d.dayOfMonth - 1L)
        }.toString()
    }

    /**
     * Checks a task off or back on (the "tog" action in app.js). Checking off a repeating task adds its next
     * occurrence at the end, open, with subtasks unticked, and the checked one stops repeating.
     */
    fun toggle(tasks: List<Task>, index: Int, today: String): List<Task> {
        val out = tasks.toMutableList()
        val t = out[index]
        val done = !t.done
        // (a done task's status isn't written, so it leaves the board column on its own)
        var checked = t.copy(done = done, doneOn = if (done) today else "")
        if (done && t.repeat.isNotEmpty()) {
            val base = t.due.ifEmpty { today }
            val from = if (base < today && t.repeat != "yearly" && t.repeat != "monthly") today else base
            val next = nextDate(from, t.repeat)
            out += t.copy(
                done = false, doneOn = "", due = next,
                remind = if (t.remind.isNotEmpty()) "$next ${t.remind.drop(11)}" else "",
                added = today, subtasks = t.subtasks.map { it.copy(done = false) },
            )
            checked = checked.copy(repeat = "")
        }
        out[index] = checked
        return out
    }

    fun write(tasks: List<Task>): String = buildString {
        append("# Tasks\n\n")
        for (t in tasks) {
            append("- [").append(if (t.done) 'x' else ' ').append("] ").append(t.title)
            if (t.due.isNotEmpty()) append(" (due: ${t.due})")
            if (t.remind.isNotEmpty()) append(" (remind: ${t.remind})")
            if (t.project.isNotEmpty()) append(" (project: ${t.project})")
            if (t.list.isNotEmpty()) append(" (list: ${t.list})")
            if (t.added.isNotEmpty()) append(" (added: ${t.added})")
            if (t.done && t.doneOn.isNotEmpty()) append(" (done: ${t.doneOn})")
            if (!t.done && t.status.isNotEmpty()) append(" (status: ${t.status})")
            if (t.repeat.isNotEmpty()) append(" (repeat: ${t.repeat})")
            if (t.priority.isNotEmpty()) append(" (priority: ${t.priority})")
            append('\n')
            for (s in t.subtasks) append("  - [").append(if (s.done) 'x' else ' ').append("] ").append(s.title).append('\n')
        }
    }
}
