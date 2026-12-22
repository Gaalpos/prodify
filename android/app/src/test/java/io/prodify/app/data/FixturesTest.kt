package io.prodify.app.data

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File

/**
 * Holds the Android parsers to the same golden files as the desktop app (spec/fixtures, made by src/app.js).
 * For each <name>.md: parsing must give <name>.json, and writing back must give <name>.out.md, byte for byte.
 */
class FixturesTest {
    private val root = File(System.getProperty("prodify.fixtures") ?: "../../spec/fixtures")
    private val today = "2026-01-01" // the date the fixtures were made with

    private fun inputs(dir: String) = File(root, dir).listFiles { f -> f.name.endsWith(".md") && !f.name.endsWith(".out.md") }!!
        .sortedBy { it.name }.also { check(it.isNotEmpty()) { "no fixtures in $root/$dir" } }

    private fun json(f: File): JsonElement = Json.parseToJsonElement(f.readText())
    private fun expectedJson(dir: String, name: String) = json(File(root, "$dir/$name.json"))
    private fun expectedOut(dir: String, name: String) = File(root, "$dir/$name.out.md").readText()

    private fun s(v: String) = JsonPrimitive(v)
    private fun strings(v: List<String>) = JsonArray(v.map(::s))
    private fun obj(vararg p: Pair<String, JsonElement>) = JsonObject(mapOf(*p))
    private fun num(n: Double): JsonPrimitive = if (n == Math.rint(n)) JsonPrimitive(n.toLong()) else JsonPrimitive(n)

    private fun <T> fileKind(dir: String, parse: (name: String, text: String) -> T, toJson: (T) -> JsonElement, write: (T) -> String) {
        for (f in inputs(dir)) {
            val name = f.name.removeSuffix(".md")
            val parsed = parse(name, f.readText())
            assertEquals("$dir/$name.json", expectedJson(dir, name), toJson(parsed))
            assertEquals("$dir/$name.out.md", expectedOut(dir, name), write(parsed))
        }
    }

    // ---------- formats ----------

    private fun Task.json() = obj(
        "done" to JsonPrimitive(done), "title" to s(title), "due" to s(due), "remind" to s(remind), "project" to s(project),
        "list" to s(list), "added" to s(added), "doneOn" to s(doneOn), "status" to s(status), "repeat" to s(repeat),
        "priority" to s(priority), "subtasks" to JsonArray(subtasks.map { obj("done" to JsonPrimitive(it.done), "title" to s(it.title)) }),
    )

    @Test fun tasks() = fileKind("tasks", { _, t -> Tasks.parse(t) }, { l -> JsonArray(l.map { it.json() }) }, Tasks::write)

    @Test fun repeatDates() {
        for (c in json(File(root, "tasks/repeat.json")).jsonArray) {
            val o = c.jsonObject
            val from = o["from"]!!.jsonPrimitive.content
            val rule = o["repeat"]!!.jsonPrimitive.content
            assertEquals("$from $rule", o["next"]!!.jsonPrimitive.content, Tasks.nextDate(from, rule))
        }
    }

    @Test fun events() = fileKind("events", { _, t -> Events.parse(t) }, { l ->
        JsonArray(l.map {
            obj("date" to s(it.date), "start" to s(it.start), "end" to s(it.end), "title" to s(it.title), "repeat" to s(it.repeat),
                "every" to JsonPrimitive(it.every), "days" to JsonArray(it.days.map(::JsonPrimitive)))
        })
    }, Events::write)

    @Test fun birthdays() = fileKind("birthdays", { _, t -> Birthdays.parse(t) }, { l ->
        JsonArray(l.map { obj("month" to s(it.month), "day" to s(it.day), "name" to s(it.name), "year" to s(it.year)) })
    }, Birthdays::write)

    @Test fun moods() = fileKind("moods", { _, t -> Moods.parse(t) }, { l ->
        JsonArray(l.map { obj("date" to s(it.date), "time" to s(it.time), "mood" to JsonPrimitive(it.mood), "emotions" to strings(it.emotions)) })
    }, Moods::write)

    private fun Prop.json(): JsonElement = when (this) {
        is Prop.Text -> s(value)
        is Prop.Items -> strings(values)
    }

    @Test fun notes() = fileKind("notes", { _, t -> FrontMatter.read(t) }, { n ->
        obj("properties" to JsonObject(n.properties.mapValues { it.value.json() }), "body" to s(n.body))
    }, FrontMatter::write)

    @Test fun lists() = fileKind("lists", { name, t -> Lists.read(name, t) }, { l ->
        JsonObject(
            mapOf("id" to s(l.id), "name" to s(l.name), "symbol" to s(l.symbol), "emoji" to s(l.emoji), "color" to s(l.color),
                "pinned" to s(l.pinned), "order" to s(l.order)) + l.extra.mapValues { it.value.json() },
        )
    }, Lists::write)

    @Test fun projects() = fileKind("projects", { name, t -> Projects.read(name, t, today) }, { p ->
        obj(
            "id" to s(p.id), "name" to s(p.name), "status" to s(p.status), "created" to s(p.created), "color" to s(p.color),
            "symbol" to s(p.symbol), "emoji" to s(p.emoji), "description" to s(p.description), "notes" to strings(p.notes),
            "milestones" to JsonArray(p.milestones.map { obj("done" to JsonPrimitive(it.done), "date" to s(it.date), "title" to s(it.title)) }),
            "files" to JsonArray(p.files.map { obj("kind" to s(it.kind), "title" to s(it.title), "url" to s(it.url), "attachment" to s(it.attachment)) }),
        )
    }, Projects::write)

    @Test fun habits() = fileKind("habits", { name, t -> Habits.read(name, t, today) }, { h ->
        obj(
            "id" to s(h.id), "name" to s(h.name), "kind" to s(h.kind), "period" to s(h.period), "health" to s(h.health),
            "link" to s(h.link), "goal" to s(h.goal), "target" to num(h.target), "unit" to s(h.unit), "symbol" to s(h.symbol),
            "emoji" to s(h.emoji), "after" to s(h.after), "created" to s(h.created), "log" to JsonObject(h.log.mapValues { s(it.value) }),
        )
    }, Habits::write)

    @Test fun habitLinksMatchTheDesktop() {
        assertEquals(json(File(root, "habits/links.json")).jsonArray.map { it.jsonPrimitive.content }.toSet(), Habits.LINKS)
    }

    // ---------- merge ----------

    @Test fun merge() {
        val cases = json(File(root, "merge/cases.json")).jsonArray
        val expected = json(File(root, "merge/expected.json")).jsonArray
        assertEquals(cases.size, expected.size)
        for ((c, e) in cases.zip(expected)) {
            val o = c.jsonObject
            fun g(k: String) = o[k]!!.jsonPrimitive.content
            assertEquals(g("name"), e.jsonObject["result"]!!.jsonPrimitive.content, Merge.merge3(g("base"), g("mine"), g("theirs")))
        }
    }

    // ---------- encryption ----------

    @Test fun encryption() {
        val v = json(File(root, "crypto/vectors.json")).jsonObject
        fun g(k: String) = v[k]!!.jsonPrimitive.content
        val account = Account.parse(g("account"))
        assertNotNull("account file parses", account)
        account!!
        val dataKey = Crypto.unbase64(g("dataKey"))

        assertArrayEquals("password", dataKey, Crypto.unlock(account, g("password")))
        assertArrayEquals("recovery key", dataKey, Crypto.unlock(account, g("recoveryKey").lowercase(), recovery = true))
        assertNull("wrong password", Crypto.unlock(account, "wrong password"))
        assertEquals(g("keyId"), Crypto.keyId(dataKey))
        assertEquals(g("keyId"), account.keyId)

        for (f in v["files"]!!.jsonArray.map { it.jsonObject }) {
            val plain = f["plain"]!!.jsonPrimitive.content
            assertEquals(plain, Crypto.decryptText(dataKey, f["disk"]!!.jsonPrimitive.content))
            // what Android writes, the desktop reads the same way (same format, fresh IV)
            val mine = Crypto.encryptText(dataKey, plain)
            assert(Crypto.isEncryptedText(mine))
            assertEquals(plain, Crypto.decryptText(dataKey, mine))
        }
        for (o in v["cloudObjects"]!!.jsonArray.map { it.jsonObject }) {
            val name = o["name"]!!.jsonPrimitive.content
            assertEquals(name, o["id"]!!.jsonPrimitive.content, Crypto.cloudId(dataKey, name))
            o["body"]?.let { assertEquals(name + "\n" + o["plain"]!!.jsonPrimitive.content, Crypto.decryptText(dataKey, it.jsonPrimitive.content)) }
        }
        val att = v["attachment"]!!.jsonObject
        val disk = Crypto.unbase64(att["disk"]!!.jsonPrimitive.content)
        assert(Crypto.isEncryptedBytes(disk))
        assertArrayEquals(Crypto.unbase64(att["plain"]!!.jsonPrimitive.content), Crypto.decryptBytes(dataKey, disk))

        val login = v["cloudLogin"]!!.jsonObject
        assertEquals(
            login["verifier"]!!.jsonPrimitive.content,
            Crypto.cloudVerifier(login["password"]!!.jsonPrimitive.content, login["email"]!!.jsonPrimitive.content),
        )
    }

    @Test fun toggleRepeatingTask() {
        val ts = Tasks.parse("- [ ] Water plants (due: 2025-12-30) (remind: 2025-12-30 08:00) (repeat: daily)\n  - [x] Balcony\n")
        val out = Tasks.toggle(ts, 0, today)
        assertEquals(2, out.size)
        assertEquals(true, out[0].done)
        assertEquals("", out[0].repeat)
        // overdue daily tasks move on from today, not from the old due date
        assertEquals("2026-01-02", out[1].due)
        assertEquals("2026-01-02 08:00", out[1].remind)
        assertEquals(false, out[1].subtasks[0].done)
        assertEquals(1, out.count { it.repeat == "daily" })
    }

}
