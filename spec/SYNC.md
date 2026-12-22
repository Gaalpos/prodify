# Sync

Two ways to keep devices in step, and both apps must support the same ones:

1. **Prodify Cloud**: the server in `cloud/` (hosted or self-hosted). End-to-end encrypted. Reference: the
   "Prodify Cloud" section of `src/app.js` (`cloudSync`) and `cloud/src/worker.js`.
2. **A synced folder** (Syncthing, Dropbox…): the app watches its folder and merges outside changes. Reference:
   "live sync" in `src/app.js` (`syncApply`). On Android this means a folder picked with the system folder picker.

Both use the same three-way merge.

## Three-way merge

Reference: `merge3` and `lcsMap` · fixtures: `fixtures/merge/cases.json` → `expected.json`

`merge3(base, mine, theirs)` merges two versions of a text file line by line, using the version both started from:

1. If `mine == base` or `mine == theirs`, the result is `theirs`. If `theirs == base`, the result is `mine`.
2. Otherwise split all three on `\n`. Map base lines to `mine` and to `theirs` with a longest common subsequence.
   Common prefix and suffix are matched first. The LCS table walk prefers moving down in base when the two choices
   tie (`L[i+1][j] >= L[i][j+1]`).
3. Walk the base lines that are kept in both sides as anchors. For each stretch between anchors: if mine didn't change
   it, take theirs; if theirs didn't change it or both made the same change, take mine; if both changed it, take
   mine, then the lines of theirs that aren't in mine.
4. Join with `\n`.

The tie-breaking in step 2 matters: a different LCS gives a different merge. Port `lcsMap` as written.

## Prodify Cloud

### Objects

Each account's data is a flat set of objects. All bodies except `account` are encrypted with the data key
(see [ENCRYPTION.md](ENCRYPTION.md)).

| Object id | Body |
| --- | --- |
| `account` | The account file, as is |
| `r/<name hash of path>` | Encrypted text of `<path>\n<content>` |
| `a/<attachment name>` | Encrypted attachment bytes (`PRDENC1\n…`) |

Settings travel as objects too, under made-up paths that never become files:

| Path | What | Who shares it |
| --- | --- | --- |
| `prodify:settings/phone` | Settings JSON for phones | every phone (Tauri Android and native Android alike) |
| `prodify:settings/computer` | Settings JSON for computers | every computer |
| `prodify:keys` | Connection keys (AI, TMDB, RAWG, Steam, RetroAchievements…) | every device |
| `prodify:home` | Home layout, when "Same Home on all devices" is on | devices that turned it on |

The settings JSON uses the desktop app's setting names (`DEF` in `app.js`). The Android app reads the names it
knows, **keeps every other key as it found it** and writes the whole object back, so it never wipes settings that
only the other app uses. The newest version of a settings object wins (no merge).

Notes from outside folders (`notes/~…`) are never synced.

### API

Requests carry `Authorization: Bearer <token>`. A 401 means the session ended: sign in again.

| Request | Answer |
| --- | --- |
| `POST /auth/start {email}` | Emails a 6-digit code |
| `POST /auth/verify {email, code, device}` | `{token, me}` or `{mfa: ticket}` |
| `POST /auth/login {email, pw: verifier, device}` | `{token, me}` or `{mfa: ticket}` |
| `POST /auth/mfa {ticket, code}` | `{token, me}` |
| `POST /auth/password {pw, old?}` | Sets the verifier |
| `GET /me` | Plan, storage used and limit |
| `GET /changes?since=<seq>` | `{items: [{id, rev, size, deleted, seq, updated}], seq, more, me}`, oldest first, 1000 at most |
| `GET /obj/<id>` | The body (`x-rev` header), or 404 |
| `PUT /obj/<id>` with `If-Match: <rev last seen, 0 if new>` | `{rev}`; 409 `{rev}` if it changed meanwhile; 413 if too large or storage is full |
| `DELETE /obj/<id>` with `If-Match` | `{rev}`, leaving a tombstone; 409 as above |

Object ids are URL-encoded in paths (`r%2F…`).

### A sync round

State kept per device, encrypted with the data key: `seq` (last change seen), and per object its `rev`, the `base`
(text as last synced) and which path an id belongs to; plus `mt`, when this device first saw each local change that
isn't uploaded yet.

1. **Note local changes.** Each file whose text differs from its base, or that was deleted locally, gets
   `mt[path] = now` (if not already set).
2. **Pull.** `GET /changes?since=seq` until `more` is false. For each item whose rev differs from the one known:
   - `account`: if its `key-id` differs from this device's, stop. It's another account, so ask the person.
     Otherwise take it.
   - `a/…`: download and store the attachment.
   - Deleted: delete the file here too, unless it was changed here after the delete (`mt[path] > updated`).
   - Otherwise download and decrypt it. The first line is the path. Settings paths are applied as settings. For a file
     that's gone here: bring it back only if there was no base or the remote change is newer. For a file that's
     here: `merge3(base or "", mine, theirs)`. Then base = theirs.
3. **Push.** Every file that differs from its base: `PUT` with `If-Match: rev`. On 409, run another round soon. Every
   base with no file: `DELETE`. Then settings objects, connection keys and any attachment referenced by a file that
   the cloud doesn't have yet (`If-Match: 0`).
4. Save the state. Run a round a few seconds after each local change, when the app opens and comes back to the
   foreground, and periodically (on Android: WorkManager, so it also runs in the background).

## Shared task lists

Lists with ids starting `sh-` are shared between accounts through `/shares`. They're not specified yet. Write that
section before the Android app supports them.
