# Prodify for Android

The native Android app: Kotlin, Jetpack Compose and Material 3 Expressive. It works on the same Markdown files and
the same Prodify Cloud account as the desktop and web app. It shares no UI code with that app, only the rules in
[`../spec`](../spec), and its tests check it against the same golden files.

It's being built up section by section. [`spec/PARITY.md`](../spec/PARITY.md) shows what's done. Until it covers
phase 1, the Tauri APK (`src-tauri/gen/android`) stays the one that's released.

## Layout

```
app/src/main/java/io/prodify/app/
  data/          formats, merge and encryption: plain Kotlin, no Android, unit-tested against spec/fixtures
    Tasks.kt  Calendar.kt  Notes.kt  Records.kt  Merge.kt  Crypto.kt  Vault.kt
  ui/
    theme/       ProdifyTheme (MaterialExpressiveTheme + expressive motion); Tokens.kt is generated
    screens/     one file per section
    ProdifyRoot.kt   tab bar (ShortNavigationBar) and the locked / loading / ready states
  AppViewModel.kt    the data folder and what the screens show from it
app/src/test/…/FixturesTest.kt   the shared fixtures
```

Keep `data/` free of Android imports. That keeps it fast to test and easy to compare with `app.js` line by line.

## Commands

From this folder (`JAVA_HOME=~/Android/jdk`):

```bash
./gradlew test
```

Runs the fixture tests: every format, the merge and the encryption vectors.

```bash
./gradlew assembleDebug
```

Builds `app/build/outputs/prodify/prodify-<version>-debug.apk`. It installs as `io.prodify.app.dev` next to the released app.

```bash
./gradlew assembleRelease
```

Builds `prodify-<version>.apk`, signed with the Tauri APK's key (from `keystore.properties` here or in
`src-tauri/gen/android`). It's `io.prodify.app`, so later it can replace the Tauri APK as an ordinary update.

## Keeping it in step with the desktop app

- **Formats:** after changing one in `app.js`, run `npm run spec:write` in the repository root, then make
  `./gradlew test` pass here. See [`spec/README.md`](../spec/README.md).
- **Text:** write English in `res/values/strings.xml` exactly as the desktop app says it, then run `npm run strings`.
  It fills `values-es/strings.xml` from `src/i18n.js`. Text only Android has goes in `values-es/strings-android.xml`.
- **Colors:** `npm run tokens` regenerates `ui/theme/Tokens.kt` from the accents and section colors in `app.js`.
- **Version:** comes from the root `package.json` (`npm run version:set 1.32.0` sets it everywhere).
