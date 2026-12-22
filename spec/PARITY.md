# Feature parity

What each app can do. Update the Android column in the same change that adds a feature, and add a row when the
desktop app gets a new feature. Until Android reaches parity on everything marked **phase 1**, the Tauri APK stays
the one released.

✅ done · 🟡 partly (say what's missing) · ⬜ not yet · — not planned there

## Foundations

| Feature | Desktop / web | Android | Phase | Notes |
| --- | --- | --- | --- | --- |
| Reads and writes the data folder ([FORMATS.md](FORMATS.md)) | ✅ | 🟡 | 1 | Tasks, lists, events, birthdays, moods, notes, projects and habits ported; `FixturesTest` checks them. Journal entries and the rest still to do |
| Account, password, recovery key | ✅ | 🟡 | 1 | Unlocking works; creating an account and changing the password don't yet |
| Encryption ([ENCRYPTION.md](ENCRYPTION.md)) | ✅ | 🟡 | 1 | Files read and written encrypted; attachments and app storage not yet |
| Prodify Cloud sync ([SYNC.md](SYNC.md)) | ✅ | ⬜ | 1 | Includes the phone settings object |
| Three-way merge | ✅ | 🟡 | 1 | Ported; `FixturesTest` checks it against `fixtures/merge`. Not used until sync arrives |
| Synced folder (Syncthing…) | ✅ | ⬜ | 2 | Android: folder picked with the system picker |
| Several users on one device | ✅ | ⬜ | 3 | |
| English and Spanish | ✅ | 🟡 | 1 | `strings.xml` generated from `i18n.js` |
| Themes, accents, light and dark | ✅ | 🟡 | 1 | Android: Material 3 Expressive, dynamic color or the Prodify accent |
| Backups and zip export | ✅ | ⬜ | 2 | |

## Sections

| Section | Desktop / web | Android | Phase | Notes |
| --- | --- | --- | --- | --- |
| Home (cards, board) | ✅ | ⬜ | 2 | |
| Tasks: lists, subtasks, due dates, priorities, repeats | ✅ | 🟡 | 1 | One list of all tasks: check off (with repeats) and add. No lists, editing or subtasks yet |
| Tasks: board columns | ✅ | ⬜ | 2 | |
| Tasks: natural-language entry ("Call mom friday 6pm !high") | ✅ | ⬜ | 1 | Port `nlTask` with its own fixtures first |
| Task reminders | ✅ (app open) | ⬜ | 1 | Android: exact alarms, so they fire with the app closed |
| Notes: editor, properties, categories, tags, templates | ✅ | ⬜ | 1 | |
| Notes: history, archive, pinned | ✅ | ⬜ | 2 | |
| Journal entries, moods, emotions | ✅ | ⬜ | 1 | |
| Reflection questions | ✅ | ⬜ | 2 | |
| Calendar: events, repeats, birthdays | ✅ | ⬜ | 2 | |
| Projects, milestones, files | ✅ | ⬜ | 2 | |
| Habits and streaks | ✅ | ⬜ | 2 | |
| Health: body, workouts, routines, meditation | ✅ | ⬜ | 3 | Formats not specified yet |
| Collections | ✅ | ⬜ | 3 | Formats not specified yet |
| Hobbies, skills, achievements, insights | ✅ | ⬜ | 3 | |
| Storage: files, Wikipedia, free books | ✅ | ⬜ | 3 | |
| Music (local files, Navidrome) | ✅ | ⬜ | 3 | |
| Search and commands | ✅ | ⬜ | 2 | |
| AI features | ✅ | ⬜ | 3 | |
| Shared task lists | ✅ | ⬜ | 3 | Protocol not specified yet |

## Android only

| Feature | Android | Notes |
| --- | --- | --- |
| Home Screen widgets (tasks, habits, mood) | ⬜ | Jetpack Glance |
| Quick Settings tile / share sheet ("Add to Prodify") | ⬜ | |
| Background sync | ⬜ | WorkManager |
| Biometric unlock | ⬜ | Data key wrapped by an Android Keystore key |
