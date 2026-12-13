// The Android half of Faro Ally's push plugin (docs/ALLY-APP.md §6.4.3):
// the FCM registration token, the permission to show notifications and the
// two notification channels.
//
// Firebase's client options come from the environment when the app is
// built, not from a committed google-services.json:
//
//     FARO_ALLY_FCM_PROJECT_ID   project_info.project_id
//     FARO_ALLY_FCM_APP_ID       client[].client_info.mobilesdk_app_id
//     FARO_ALLY_FCM_API_KEY      client[].api_key[].current_key
//     FARO_ALLY_FCM_SENDER_ID    project_info.project_number
//
// (the names on the right are where each is found in google-services.json).
// All four, or none. A build without them has no push: the Rust half reads
// the same variables (src/lib.rs) and gives the core no push address.

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

val fcmOptions: Map<String, String> = listOf("PROJECT_ID", "APP_ID", "API_KEY", "SENDER_ID")
    .associateWith { providers.environmentVariable("FARO_ALLY_FCM_$it").orNull?.trim().orEmpty() }
val fcmGiven = fcmOptions.filterValues { it.isNotEmpty() }.keys
if (fcmGiven.isNotEmpty() && fcmGiven.size != fcmOptions.size) {
    val missing = (fcmOptions.keys - fcmGiven).joinToString { "FARO_ALLY_FCM_$it" }
    throw GradleException(
        "Faro Ally's push plugin needs all four FARO_ALLY_FCM_* variables or none. Missing: $missing"
    )
}

fun javaString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "org.faro_project.ally.push"
    compileSdk = 36

    defaultConfig {
        // Android 11, as the app (apps/ally/src-tauri/gen/android/app).
        minSdk = 30

        consumerProguardFiles("consumer-rules.pro")
        for ((name, value) in fcmOptions) {
            buildConfigField("String", "FCM_$name", javaString(value))
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    buildFeatures {
        buildConfig = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_1_8
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.9.0")
    implementation("androidx.appcompat:appcompat:1.6.0")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.15.3")
    // Firebase Cloud Messaging only: no Analytics, no google-services plugin.
    implementation("com.google.firebase:firebase-messaging:26.0.3")
    // Messaging brings these two at run time only; the plugin names their
    // types (Task, GoogleApiAvailabilityLight), so it asks for them itself.
    implementation("com.google.android.gms:play-services-basement:18.9.0")
    implementation("com.google.android.gms:play-services-tasks:18.4.1")
    testImplementation("junit:junit:4.13.2")
    implementation(project(":tauri-android"))
}
