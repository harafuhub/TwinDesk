plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.twindesk.android"
    compileSdk = 37
    defaultConfig {
        applicationId = "com.twindesk.android"
        minSdk = 29 // Android 10: wireless debugging needs 11, everything else works from 10
        targetSdk = 36
        versionCode = 30300
        versionName = "3.3.0"
        manifestPlaceholders["appLabel"] = "TwinDesk"
    }
    // Two builds of the same app (same id and signature, so one installs over the other):
    //   standard — what people download: no notification access, SMS or Accessibility service, which
    //              Play Protect blocks on apps installed from a browser, a messaging app or a file manager;
    //   full     — with them (notifications, Messages, the mouse and keyboard without ADB): the computer
    //              installs it over the standard one through wireless debugging, which Play Protect doesn't check.
    //   fdroid   — what F-Droid builds and signs: the full one without Google's code scanner (Scan QR
    //              code opens the Camera app) or the updater (F-Droid updates it).
    flavorDimensions += "dist"
    productFlavors {
        create("standard") {
            dimension = "dist"
            buildConfigField("boolean", "NOTIF_LISTENER", "false")
            buildConfigField("boolean", "ACCESSIBILITY", "false")
            buildConfigField("boolean", "UPDATER", "true")
        }
        create("full") {
            dimension = "dist"
            buildConfigField("boolean", "NOTIF_LISTENER", "true")
            buildConfigField("boolean", "ACCESSIBILITY", "true")
            buildConfigField("boolean", "UPDATER", "true")
        }
        create("fdroid") {
            dimension = "dist"
            buildConfigField("boolean", "NOTIF_LISTENER", "true")
            buildConfigField("boolean", "ACCESSIBILITY", "true")
            buildConfigField("boolean", "UPDATER", "false")
        }
    }
    sourceSets {
        // Google's code scanner (src/gms) in the GitHub builds; without it in F-Droid's (src/fdroid).
        getByName("standard").kotlin.srcDir("src/gms/java")
        getByName("full").kotlin.srcDir("src/gms/java")
        // Shizuku (Permissions › Without a computer, Elevate.kt) in the full build only.
        getByName("full").kotlin.srcDir("src/shizuku/java")
        getByName("standard").kotlin.srcDir("src/noshizuku/java")
        getByName("fdroid").kotlin.srcDir("src/noshizuku/java")
    }
    buildTypes {
        // A debug build installs beside the downloaded app: its own id (shortcuts in src/debug) and name.
        debug {
            applicationIdSuffix = ".dev"
            manifestPlaceholders["appLabel"] = "TwinDesk Dev"
        }
        release {
            isMinifyEnabled = false
            // Sideloaded from GitHub releases: signed with this machine's debug key until a release key exists.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    lint {
        checkReleaseBuilds = false
    }
    packaging {
        jniLibs {
            // com.wireguard.android:tunnel is here for its key pair only (PhoneTun.kt, PeerTun.kt, pure Java); its
            // own wireguard-go (GoBackend) never runs: the client for the other phone's tunnel is in relaywg too
            // (native/relaywg/tdclient_linux.go), so the app carries one Go runtime and its libraries stay out.
            excludes += listOf("**/libwg-go.so", "**/libwg-quick.so", "**/libwg.so")
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("com.squareup.okhttp3:okhttp:5.5.0")
    // Shizuku (General › Permissions › Without a computer), full build only: its small client API; the app itself is the person's own install.
    "fullImplementation"("dev.rikka.shizuku:api:13.1.5")
    "fullImplementation"("dev.rikka.shizuku:provider:13.1.5")
    // Scan QR code (pairing): Google's scanner, no camera permission. Not in the F-Droid build (proprietary).
    "standardImplementation"("com.google.android.gms:play-services-code-scanner:16.1.0")
    "fullImplementation"("com.google.android.gms:play-services-code-scanner:16.1.0")
    // Phone's internet › All apps (PhoneTun.kt): WireGuard's key pair, and the endpoint itself, native/relaywg
    // built by gomobile into libs/relaywg.aar (native/relaywg/build-aar.ps1; not in git). Without it the
    // app still builds and says the tunnel can't (phonetun.state {can: false}).
    implementation("com.wireguard.android:tunnel:1.0.20260102")
    implementation(fileTree("libs") { include("*.aar") })
    testImplementation("junit:junit:4.13.2")
}
