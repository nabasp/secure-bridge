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

        // DEMO ONLY: dev-server URL for the web example (emulator loopback).
        buildConfigField("String", "DEV_SERVER_URL", "\"http://10.0.2.2:5173\"")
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
val copyWebDist by tasks.registering(Copy::class) {
    from(rootProject.projectDir.resolve("../examples/web-react/dist"))
    into(layout.projectDirectory.dir("src/main/assets/web"))
    onlyIf { rootProject.projectDir.resolve("../examples/web-react/dist/index.html").exists() }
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
