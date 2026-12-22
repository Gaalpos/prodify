# Prodify spec

Prodify has two apps: the desktop and web app (`src/` and `src-tauri/`, written in JavaScript and Rust) and the native
Android app (`android/`, Kotlin and Jetpack Compose). They share no UI code. What they share is what has to match
exactly, or one app would damage the other's data:

| File | What it pins down |
| --- | --- |
| [FORMATS.md](FORMATS.md) | The data folder: every file, its Markdown syntax and how it's written back |
| [ENCRYPTION.md](ENCRYPTION.md) | The account file, the data key, encrypted files, attachments and hidden names |
| [SYNC.md](SYNC.md) | Prodify Cloud: objects, revisions, the sync round, merging and conflicts |
| [PARITY.md](PARITY.md) | Which features each app has, so gaps are visible |
| [fixtures/](fixtures) | Golden files: inputs, what they parse to and what is written back, plus encryption vectors |
| [tokens.json](tokens.json) | Colors (themes, accents, section colors) exported from `app.js` |

## The desktop app is the reference

`app.js` came first and holds the real behavior. The fixtures are **made by it**: `tools/appjs.mjs` pulls the
parsing, writing, merge and encryption functions straight out of `src/app.js` and runs them in Node, so the expected
files can't drift from what the desktop app does.

```bash
npm run spec
```

That checks every fixture against `app.js`. The Android app's unit tests (`android/app/src/test`) read the very same
files, so both apps are held to one set of answers.

## Changing a format

1. Change `app.js`.
2. Update the matching section of FORMATS.md (or ENCRYPTION.md / SYNC.md).
3. Add or change a fixture input that shows the change, then run `npm run spec:write` and read the diff.
4. Make the Android app pass its fixture tests (`cd android && ./gradlew test`).
5. Ship both, or make sure the older app still reads the new form, because people run mixed versions while syncing.

`npm run spec` fails when step 3 was forgotten, and the Android tests fail when step 4 was.

## Other shared pieces

- **Interface text:** the Android app writes its English strings in `res/values/strings.xml`. Running
  `node spec/tools/strings.mjs` fills `res/values-es/strings.xml` from `src/i18n.js`, so a phrase is translated
  once. It lists the strings that have no Spanish yet.
- **Colors:** `node spec/tools/tokens.mjs` exports the themes, accents and section colors from `app.js` into
  `tokens.json` and generates `android/.../ui/theme/Tokens.kt`.
- **Version:** `node spec/tools/version.mjs 1.32.0` sets the same version in `package.json`, `Cargo.toml`,
  `tauri.conf.json` and the Android app.
