// AGP 9 compiles Kotlin itself (built-in Kotlin), so only the Compose compiler plugin is added,
// pinned to the same Kotlin version. Same setup as Wasabi, Deckard and Avisa.
plugins {
    id("com.android.application") version "9.3.1" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.10" apply false
}
