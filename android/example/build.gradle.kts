plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21"
}

android {
    namespace = "dev.securebridge.example"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.securebridge.example"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // DEMO ONLY: dev-server URL for the web example. Uses localhost (not the
        // 10.0.2.2 emulator loopback) so the WebView origin is a secure context —
        // crypto.subtle is only available on https/localhost, and the SDK needs it.
        // Requires `adb reverse tcp:5173 tcp:5173` to reach the host dev server.
        buildConfigField("String", "DEV_SERVER_URL", "\"http://localhost:5173\"")
        buildConfigField("boolean", "USE_DEV_SERVER", "true")
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

// DEMO ONLY: bundle the built web example for the assets mode + instrumented test.
// Sync (not Copy) so a rebuild with a new bundle hash cannot leave a stale
// orphaned asset behind alongside the current one.
val copyWebDist by tasks.registering(Sync::class) {
    // Local (not a top-level script `val`, which would become a script-object field)
    // so the onlyIf spec captures a plain serializable File rather than a reference to
    // the script/`rootProject` object, which the configuration cache cannot serialize.
    val webDistDir = rootProject.projectDir.resolve("../examples/web-react/dist")
    from(webDistDir)
    into(layout.projectDirectory.dir("src/main/assets/web"))
    onlyIf { webDistDir.resolve("index.html").exists() }
}

tasks.named("preBuild") { dependsOn(copyWebDist) }

dependencies {
    implementation(project(":securebridge"))
    implementation("androidx.activity:activity-compose:1.9.0")
    implementation(platform("androidx.compose:compose-bom:2024.06.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.webkit:webkit:1.11.0")

    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.1")
    androidTestImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
}
