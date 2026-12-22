import com.android.build.api.artifact.SingleArtifact
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// One version for every Prodify app: it comes from the repository's package.json (spec/tools/version.mjs sets it).
// The version code uses the same formula as the Tauri APK (1.31.1 → 1031001), so this app can replace it later.
val appVersion: String = Regex("\"version\"\\s*:\\s*\"([^\"]+)\"")
    .find(rootProject.file("../package.json").readText())?.groupValues?.get(1) ?: "0.0.0"
val appVersionCode: Int = (appVersion.split('.', '-').take(3).map { it.toIntOrNull() ?: 0 } + listOf(0, 0, 0))
    .let { (a, b, c) -> a * 1_000_000 + b * 1_000 + c }

// Release signing: the same key as the Tauri APK, so installs upgrade in place. keystore.properties here (or the
// Tauri project's) holds keyAlias, keyPassword, storeFile and storePassword; it is never committed.
val keystoreProps = Properties().apply {
    listOf(rootProject.file("keystore.properties"), rootProject.file("../src-tauri/gen/android/keystore.properties"))
        .firstOrNull { it.exists() }?.inputStream()?.use { load(it) }
}

android {
    namespace = "io.prodify.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.prodify.app"
        minSdk = 26
        targetSdk = 36
        versionCode = appVersionCode
        versionName = appVersion
    }

    signingConfigs {
        if (keystoreProps.getProperty("storeFile") != null) create("release") {
            storeFile = file(keystoreProps.getProperty("storeFile"))
            storePassword = keystoreProps.getProperty("storePassword")
            keyAlias = keystoreProps.getProperty("keyAlias")
            keyPassword = keystoreProps.getProperty("keyPassword")
        }
    }

    buildTypes {
        debug {
            // Installs next to the released app instead of over it.
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    // The fixture tests read the shared golden files in ../spec/fixtures.
    testOptions {
        unitTests.all {
            it.systemProperty("prodify.fixtures", rootProject.file("../spec/fixtures").absolutePath)
        }
    }
}

// After assembling, copy the APK to build/outputs/prodify/ as prodify-<version>.apk (or -debug.apk).
androidComponents {
    onVariants { variant ->
        val suffix = if (variant.buildType == "release") "" else "-${variant.name}"
        val cap = variant.name.replaceFirstChar { it.uppercase() }
        val copyApk = tasks.register<Copy>("copy${cap}VersionedApk") {
            from(variant.artifacts.get(SingleArtifact.APK)) { include("*.apk") }
            into(layout.buildDirectory.dir("outputs/prodify"))
            rename(".*\\.apk", "prodify-$appVersion$suffix.apk")
        }
        tasks.matching { it.name == "assemble$cap" }.configureEach { finalizedBy(copyApk) }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.08.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    // Material 3 Expressive (MaterialExpressiveTheme, MotionScheme.expressive, flexible app bars, LoadingIndicator…)
    implementation("androidx.compose.material3:material3:1.5.0-alpha18")
    implementation("androidx.compose.material:material-icons-extended")
    // Color schemes from the Prodify accent when wallpaper colors are off
    implementation("com.materialkolor:material-kolor:4.1.1")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.2")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.2")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    debugImplementation("androidx.compose.ui:ui-tooling")
    implementation("androidx.compose.ui:ui-tooling-preview")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
}
