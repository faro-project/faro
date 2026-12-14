// The Android half of Faro Ally's Keystore plugin (docs/ALLY-APP.md §9.3,
// "On Android"): the key that needs a Class 3 fingerprint or face for every
// use, and BiometricPrompt. It uses Android's own BiometricPrompt
// (android.hardware.biometrics, API 30 for setAllowedAuthenticators), as
// the member's app does, so it needs no AndroidX biometric library.

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.faro_project.ally.keystore"
    compileSdk = 36

    defaultConfig {
        // Android 11, as the app (apps/ally/src-tauri/gen/android/app):
        // setUserAuthenticationParameters and setAllowedAuthenticators.
        minSdk = 30

        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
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
    implementation(project(":tauri-android"))
}
