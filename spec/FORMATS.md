# Data formats

Everything a person writes in Prodify is plain text in one folder (`~/Prodify` on the desktop). Paths below are
relative to that folder and always use `/`. Text is UTF-8 with `\n` line endings. Both apps must read every form
described here and write exactly the form shown, because the same folder or cloud account is used from both.

Each section names the `app.js` function that is the reference, and the fixtures that pin it down.

## Folder layout

| Path | What it is | Spec |
| --- | --- | --- |
| `prodify-account.md` | Account: name and the locked data key | [ENCRYPTION.md](ENCRYPTION.md) |
| `tasks.md` | All tasks | [Tasks](#tasks) |
| `lists/<id>.md` | Task lists (`today`, `all` and `completed` are built in) | [Lists](#lists) |
| `events.md` | Calendar events | [Events](#events) |
| `birthdays.md` | Birthdays | [Birthdays](#birthdays) |
| `notes/<Title> <YYYY-MM-DD>.md` | Notes | [Notes](#notes-and-properties) |
| `archive/…` | Archived notes, same format as `notes/` | |
| `templates/<Name>.md` | Note templates (`Note`, `Daily note`, `Journal entry`) | Notes |
| `history/<path without .md>/…` | Earlier versions of a note | not yet |
| `journal/entries/<YYYY-MM-DD HH-MM>.md` | Journal entries | [Journal](#journal) |
| `journal/<YYYY-MM-DD>.md` | Older day files (read, still written for day moods) | [Journal](#journal) |
| `journal/moods.md` | Mood check-ins | [Moods](#mood-check-ins) |
| `questions.md` | Reflection questions asked | [Questions](#reflection-questions) |
| `projects/<id>.md` | Projects | [Projects](#projects) |
| `habits/<id>.md` | Habits and their log | [Habits](#habits) |
| `attachments/<name>` | Photos and PDFs, linked from other files | [Attachments](#attachments) |
| `collections/<type>/…` | Books, movies, series, anime, games | not yet |
| `health/…` | Body, workouts, routines, meditation | not yet |
| `hobbies/<id>.md`, `skills/<id>.md` | Hobbies and skills | not yet |
| `focus.md`, `quotes.md`, `board.md` | Focus sessions, quotes, Home board | not yet |
| `notes/~<id>/…` | Notes from an outside folder (desktop only; never encrypted or synced) | |

"Not yet" means the format isn't written down here yet. Add it (with fixtures) before the Android app touches
those files.

**Rule for every file:** keep files and lines you don't understand. The apps rewrite whole files (`tasks.md`,
`events.md`…), so the Android app must not write a file it has only partly parsed. Where `app.js` itself drops lines,
that's listed under [Quirks](#quirks).

## Dates and numbers

- Dates are `YYYY-MM-DD`, times `HH:MM` (24-hour, zero-padded when written), both in the device's local time.
- Numbers are written the JavaScript way: `3`, not `3.0`; `2.5` stays `2.5`.

## Tasks

`tasks.md` · reference: `parseTasks`, `taskMd`, `putTasks` · fixtures: `fixtures/tasks/`

```
# Tasks

- [ ] Title (due: 2026-01-04) (remind: 2026-01-04 18:30) (project: launch) (list: work) (added: 2025-12-30) (status: doing) (repeat: weekly) (priority: high)
  - [ ] Subtask
  - [x] Done subtask
```

- A task line is `- [ ] ` (open) or `- [x] ` / `- [X] ` (done), then the title, then optional attributes, **in this
  order**, each written as ` (name: value)`:

  | Attribute | Value | Field |
  | --- | --- | --- |
  | `due` | `YYYY-MM-DD` | `due` |
  | `remind` | `YYYY-MM-DD HH:MM` | `remind` |
  | `project` | project id | `project` |
  | `list` | list id | `list` |
  | `added` | `YYYY-MM-DD` | `added` |
  | `done` | `YYYY-MM-DD`, written only when the task is done | `doneOn` |
  | `status` | board column id, `[a-z0-9-]{1,40}`, written only when the task is open | `status` |
  | `repeat` | `daily` `weekdays` `weekly` `monthly` `yearly` | `repeat` |
  | `priority` | `high` `medium` `low` | `priority` |

  The exact pattern is `TRE` in `app.js`. Trailing whitespace is ignored.
- An attribute out of order, or an unknown one, is **part of the title** (see the `subtasks-and-noise` fixture).
- A line starting with whitespace then `- [ ] ` / `- [x] ` right after a task is a subtask of it, at any depth.
  Subtasks are written back with two spaces.
- Writing: `# Tasks`, a blank line, then every task (with its subtasks), each line ending in `\n`.
- Repeating tasks: checking one off adds a new open copy (same title, list, project, priority and subtasks unticked)
  with `due` (and `remind`) moved to the next date: next day; next Monday–Friday; +7 days; same day next month; same
  day next year (`repNext`).

## Lists

`lists/<id>.md` · reference: `getList`, `putList` · fixtures: `fixtures/lists/`

Front matter only (see [Notes](#notes-and-properties) for the syntax):
`name`, `symbol` (Phosphor icon name), `emoji`, `color` (`#rrggbb`, quoted when written), `pinned` (`true`/`false`),
`order` (number), and optionally `columns` (board columns, comma-separated).

Built-in lists have defaults that a file overrides field by field:

| id | name | symbol | emoji | color | pinned | order |
| --- | --- | --- | --- | --- | --- | --- |
| `today` | Today | calendar-check | 📅 | `#4a8fd9` | true | 1 |
| `all` | All | tray | 📥 | `#7a8794` | true | 2 |
| `completed` | Completed | check-circle | ✅ | `#5fa57f` | false | 3 |

Any other list without a file: name = id, `list-bullets`, 📋, `#6f7fb0`, not pinned, order 99. An invalid color
becomes `#6f7fb0`. Lists whose id starts with `sh-` are shared through Prodify Cloud.

Built-in lists are filters, not stored lists: **Today** = due today or earlier and (open or done today);
**All** = every task; **Completed** = done tasks.

## Events

`events.md` · reference: `events`, `putEvents`, `repStr`, `evHits` · fixtures: `fixtures/events/`

```
# Events

- 2026-01-05: Dentist
- 2026-01-06: 09:00-10:30 Team sync
- 2026-01-08: Rotating shift (repeat: every 2 weeks on mon,wed,fri)
```

- `- YYYY-MM-DD: ` then the text. If the text starts with `H:MM` or `HH:MM`, optionally `-` or `–` and an end time,
  then a space, the event is timed. Times are zero-padded when written, and the dash is always written as `-`.
- A trailing ` (repeat: daily|weekly|monthly|yearly)` or ` (repeat: every N weeks)`, either optionally followed by
  ` on mon,tue,…`, makes it repeat. `every N weeks` means weekly with `every = N`. Weekdays are numbered
  `sun=0 … sat=6`.
- Writing a weekly repeat: `weekly` alone, or `every N weeks` (N > 1) and/or ` on <days>` with the days sorted
  Monday first.
- Lines that don't match are dropped on writing.
- A weekly event happens on its listed days (or on its own weekday) in weeks counted from the week it starts in, with
  weeks starting on the day set in Settings. It happens when that count modulo `every` is 0. Monthly: same day of the
  month. Yearly: same month and day.

## Birthdays

`birthdays.md` · reference: `bdays`, `bdWrite` · fixtures: `fixtures/birthdays/`

`- MM-DD: Name` or `- MM-DD: Name (YYYY)` (year of birth). Written sorted by month and day, under `# Birthdays`.
On the calendar they show as all-day events titled `🎂 Name` or `🎂 Name turns N`.

## Notes and properties

`notes/*.md`, `archive/*.md`, `templates/*.md` · reference: `parseFM`, `readNote`, `writeNote`, `yv` ·
fixtures: `fixtures/notes/`

Properties are YAML front matter in the form Obsidian uses:

```
---
created: 2026-01-02
tags:
  - idea
categories:
  - "[[Books]]"
pinned: true
empty:
---
Body
```

Reading:
- Front matter is the text between a first line `---` and the next line `---`. Without it, everything is the body.
- `key: value` sets a value; `key:` (or `null`, `~`) is empty; following `  - item` lines make it a list;
  `key: [a, b]` is an inline list (but `[[Link]]` is a value). Values in `"…"` are JSON strings; values in `'…'` have
  `''` for a quote. Every value is kept as text (`true` and `4` stay the strings `"true"` and `"4"`).
- `tags`, `categories` and `aliases` are always lists. Categories are read without their `[[ ]]`, and an alias after
  `|` is dropped (see [Quirks](#quirks)).

Writing: keys in their original order; lists as `key:` plus `  - item` lines, or a bare `key:` when empty; empty
values as a bare `key:`; categories as `"[[Name]]"`. A value is quoted (as a JSON string) when it starts with one of
`[ ] { } " ' ! & * > | % @ \` # , ? : -`, contains `: ` or ` #`, starts or ends with whitespace, or is
`null`/`~`/`yes`/`no`. The exceptions are `true`, `false` and template placeholders such as `{{date}}`, which are
never quoted.

File names: `<Title> <YYYY-MM-DD>.md`. The title is the note's title, else its first non-empty line without leading
`#`, else `Untitled`. Characters `/ \ : * ? " < > | # ^ [ ]` and control characters become spaces, runs of spaces
collapse, leading dots go, and the title is cut to 80 characters. A clash adds ` 2`, ` 3`… (`safeName`, `noteKeyFor`).
The date is the `created` property.

## Journal

Reference: `jeRead`, `addEntry`, `setMood`.

- **Entries** (current form): `journal/entries/<YYYY-MM-DD HH-MM>.md`, a note made from `templates/Journal entry.md`
  with the properties `created` (date), `time` (`HH:MM`), `mood` (`1`–`5`), `location`, `categories` and `emotions`
  (a list). When `created` or `time` is missing, they come from the file name.
- **Day files** (older form, still read): `journal/<YYYY-MM-DD>.md` with front matter `date:` and an optional
  `mood: N`, then one `## HH:MM` or `## HH:MM — Question` section per entry.
- A day's mood is the rounded average of its check-ins, its entries' moods and the day file's mood.

## Mood check-ins

`journal/moods.md` · reference: `moodsRead`, `moodsWrite` · fixtures: `fixtures/moods/`

`- YYYY-MM-DD HH:MM: N` or `- YYYY-MM-DD HH:MM: N · Emotion, Emotion`, where N is 1–5 (Low, Down, Okay, Good, Great).
Written sorted by date and time under `# Mood check-ins`.

## Reflection questions

`questions.md`: `- YYYY-MM-DD: Question` for each question asked, and `- ~~YYYY-MM-DD: Question~~` for one deleted.
A question is never asked twice. Answers live in journal entries.

## Projects

`projects/<id>.md` · reference: `parseP`, `putP` · fixtures: `fixtures/projects/`

```
---
name: Launch 1.0
status: active
created: 2025-11-01
color: #6f7fb0
symbol: rocket
emoji: 🚀
---

Description, any Markdown.

## Notes

- notes/Launch plan 2025-11-01.md

## Milestones

- [x] 2025-12-01: Beta

## Files

- [Design doc](https://example.com/doc)
- ![Mockup](../attachments/mockup.jpg)
- [Spec](../attachments/spec.pdf)
```

- The id is the file name. New ids are the name in lowercase, with anything that isn't a letter or digit turned into
  `-` (`slug`).
- Front matter fields are read line by line (`name: value`), not as YAML. `status` defaults to `active`, and `name`
  to the id. `color`, `symbol` and `emoji` are written only when set.
- Description: the body before `## Notes`. Notes: `- notes/….md` or `- archive/….md` lines under `## Notes`.
  Milestones are sorted by date when written. Files: a link with `!` is an image; one to `attachments/*.pdf` is a PDF;
  anything else is a link. Empty Milestones and Files sections are left out.
- Tasks belong to a project through `(project: <id>)`.

## Habits

`habits/<id>.md` · reference: `parseH`, `putH` · fixtures: `fixtures/habits/`

```
---
name: Drink water
type: number
health: healthy
goal: atleast
target: 2.5
unit: L
created: 2025-12-01
---

## Log

- 2025-12-31: 3.5
- 2026-01-01: 2
```

| Field | Values | Default / older forms |
| --- | --- | --- |
| `type` | `yesno`, `number` | `yesno` |
| `health` | `healthy`, `unhealthy`, `none` | `healthy`; older `polarity: bad` = `unhealthy` |
| `link` | `meditation`, `workouts`, `journal`, `mood`, `question`, … (`HLINK`) | older `workouts: true` / `meditation: true` |
| `period` | `weekly` (written only then) | daily |
| `goal` | `atleast`, `lessthan` | `atleast` |
| `target` | number | 0 |
| `unit` | text, numeric habits only | |
| `symbol`, `emoji`, `after` | written only when set | |

`goal` and `target` are written for numeric or weekly habits, and `unit` for numeric ones. The log is one line per
day, `- YYYY-MM-DD: value` (`yes` / `no` or a number), written in date order. A linked habit is ticked
automatically from that part of the app.

## Attachments

Photos are resized to at most 2048 px (JPEG) and stored as `attachments/<name>`. Files link them with standard
Markdown, `![](../attachments/<name>.jpg)`, so Obsidian shows them. Collection covers use `[[<name>.jpg]]`. Names
are `[A-Za-z0-9._-]{1,200}`.

## Quirks

Behavior of `app.js` that the fixtures record. The Android app matches it; fix it on both sides together if at all.

1. **Lines that aren't tasks are dropped** from `tasks.md` when it's rewritten (as are non-event lines in
   `events.md`), so text typed into those files by hand is lost on the next change.
2. **Category aliases are lost:** `"[[People|Friends]]"` is read as `People` and written back as `"[[People]]"`.
3. **Project colors aren't quoted:** `color: #6f7fb0` is fine for Prodify, but for YAML (and so for Obsidian) it is a
   comment, which makes the color empty.
4. **Same line changed on two devices:** the merge keeps both versions, this device's first (see SYNC.md).
