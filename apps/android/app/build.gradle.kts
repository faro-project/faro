import java.util.Locale
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.paparazzi)
}

// The Rust core (crates/faro-android) is built into native libraries and
// Kotlin bindings (package org.faro_project.core) by build-android.sh. It needs the
// Android NDK, cargo-ndk and the Rust Android targets (see ../README.md).
val repoRoot = rootProject.projectDir.resolve("../..").canonicalFile
val generatedDir = layout.buildDirectory.dir("generated/faro")

// -Pfaro.generatedDir=<dir> uses bindings and libraries somebody already
// built (a directory with jniLibs/<abi>/libfaro_android.so and kotlin/).
val prebuilt = providers.gradleProperty("faro.generatedDir")
val faroGenerated: Provider<Directory> = prebuilt
    .map { rootProject.layout.projectDirectory.dir(it) }
    .orElse(generatedDir)

// -Pfaro.onnx=false builds the core without ONNX Runtime, and so without the model.
val withOnnx = providers.gradleProperty("faro.onnx").orNull != "false"

// -Pfaro.dev=true builds the core with its `dev` feature: it reads lowered detection thresholds
// from <noBackupFilesDir>/faro/dev-thresholds.toml (docs/DEVELOPMENT.md). Never for a release.
val withDev = providers.gradleProperty("faro.dev").orNull == "true"

// -Pfaro.modelDir=<dir> (or FARO_MODEL_DIR) packages the image model: the directory that
// crates/faro-detect/models/opennsfw/build.sh writes (manifest.json, opennsfw-int8.onnx and
// NOTICE.txt). Without it the app has no model and rates from context signals only.
val modelDir: File? = (providers.gradleProperty("faro.modelDir").orNull ?: System.getenv("FARO_MODEL_DIR"))
    ?.takeIf { it.isNotBlank() && withOnnx }
    ?.let { rootProject.layout.projectDirectory.asFile.resolve(it).canonicalFile }

// -Pfaro.domainsDir=<dir> (or FARO_DOMAINS_DIR) packages the domain list: the directory that
// crates/faro-android/build-domains.sh writes (domains.bin, domains.manifest.json, NOTICE.txt).
// Without it the core rates browser addresses without domain categories.
val domainsDir: File? = (providers.gradleProperty("faro.domainsDir").orNull ?: System.getenv("FARO_DOMAINS_DIR"))
    ?.takeIf { it.isNotBlank() }
    ?.let { rootProject.layout.projectDirectory.asFile.resolve(it).canonicalFile }

// A release build must carry what it would otherwise report as missing at run time (#214): the
// image model and the domain list, with ONNX Runtime and without the dev thresholds. Checked when
// the task graph is known, so debug builds and unit tests stay free.
gradle.taskGraph.whenReady {
    val release = allTasks.any {
        it.project == project && it.name.contains("Release") &&
            (it.name.startsWith("assemble") || it.name.startsWith("bundle") || it.name.startsWith("package"))
    }
    if (release) {
        val missing = listOfNotNull(
            "ONNX Runtime (not -Pfaro.onnx=false)".takeIf { !withOnnx },
            "the image model (-Pfaro.modelDir)".takeIf { modelDir == null },
            "the domain list (-Pfaro.domainsDir)".takeIf { domainsDir == null },
            "no dev thresholds (not -Pfaro.dev=true)".takeIf { withDev },
        )
        if (missing.isNotEmpty()) {
            throw GradleException("a release build needs ${missing.joinToString(", ")}")
        }
    }
}

// The shell that runs build-android.sh. On Windows `bash` on PATH is often
// WSL's (System32\bash.exe), which can't see this toolchain, so prefer Git
// Bash; -Pfaro.bash=<path> overrides it.
val bash: String = providers.gradleProperty("faro.bash").orNull
    ?: if (System.getProperty("os.name").startsWith("Windows")) {
        listOfNotNull(System.getenv("ProgramFiles"), System.getenv("ProgramW6432"))
            .map { File(it, "Git/bin/bash.exe") }
            .firstOrNull { it.isFile }?.path ?: "bash"
    } else {
        "bash"
    }

val buildFaroCore = tasks.register<Exec>("buildFaroCore") {
    group = "build"
    description = "Builds the Rust core (libfaro_android.so) and its UniFFI Kotlin bindings."
    val out = generatedDir
    workingDir = repoRoot
    // Forward slashes: bash reads backslashes in Windows paths as escapes.
    commandLine(
        bash,
        "crates/faro-android/build-android.sh",
        out.get().asFile.absolutePath.replace('\\', '/'),
        *(if (withOnnx) emptyArray() else arrayOf("--no-onnx")),
        *(if (withDev) arrayOf("--dev") else emptyArray()),
    )
    inputs.property("withOnnx", withOnnx)
    inputs.property("withDev", withDev)
    inputs.dir(repoRoot.resolve("crates/faro-android")).withPropertyName("faroAndroidCrate")
    inputs.file(repoRoot.resolve("Cargo.lock")).withPropertyName("cargoLock")
    outputs.dir(out)
    onlyIf { !prebuilt.isPresent }
}

// The assets: ONNX Runtime's notices (from the core build); with -Pfaro.modelDir, the image
// model (assets/model/opennsfw/) and its notice; with -Pfaro.domainsDir, the domain list
// (assets/domains/) and its notice. PackagedAssets copies both to app-private storage at startup.
val faroAssets = layout.buildDirectory.dir("generated/faro-assets")
val prepareFaroAssets = tasks.register<Sync>("prepareFaroAssets") {
    val dir = modelDir
    val domains = domainsDir
    into(faroAssets)
    from(faroGenerated.map { it.dir("notices") }) { into("notices") }
    // The interface typeface's licence (the font files come in through prepareFaroRes).
    from(fontsDir.resolve("FiraCode-OFL.txt")) {
        into("notices")
        rename { "fira-code.txt" }
    }
    if (domains != null) {
        for (f in listOf("domains.manifest.json", "domains.bin", "NOTICE.txt")) {
            if (!domains.resolve(f).isFile) {
                throw GradleException("faro.domainsDir $domains has no $f (crates/faro-android/build-domains.sh writes it)")
            }
        }
        from(domains) {
            include("domains.manifest.json", "domains.bin")
            into("domains")
        }
        from(domains.resolve("NOTICE.txt")) {
            into("notices")
            rename { "domains.txt" }
        }
    }
    if (dir != null) {
        for (f in listOf("manifest.json", "opennsfw-int8.onnx")) {
            if (!dir.resolve(f).isFile) {
                throw GradleException("faro.modelDir $dir has no $f (crates/faro-detect/models/opennsfw/build.sh writes it)")
            }
        }
        from(dir) {
            include("manifest.json", "opennsfw-int8.onnx")
            into("model/opennsfw")
        }
        val notice = dir.resolve("NOTICE.txt")
        if (notice.isFile) {
            from(notice) {
                into("notices")
                rename { "opennsfw.txt" }
            }
        } else {
            // A model directory without the NOTICE.txt that build.sh writes: make it from the manifest.
            @Suppress("UNCHECKED_CAST")
            val manifest = groovy.json.JsonSlurper().parse(dir.resolve("manifest.json")) as Map<String, Any?>
            @Suppress("UNCHECKED_CAST")
            val attribution = manifest["attribution"] as Map<String, Any?>
            doLast {
                val text = "OpenNSFW image classifier (${manifest["name"]} ${manifest["version"]})\n\n" +
                    "Faro's on-device image classifier is OpenNSFW by ${attribution["author"]}, used\n" +
                    "under the ${manifest["license"]} licence below.\n\n" +
                    "Source:  ${attribution["source_url"]}\n" +
                    "Licence: ${attribution["license_url"]}\n" +
                    "Changes: ${attribution["changes"]}\n\n${manifest["license_text"]}\n"
                faroAssets.get().asFile.resolve("notices/opennsfw.txt").apply { parentFile.mkdirs() }.writeText(text)
            }
        }
    }
    inputs.property("modelDir", dir?.path ?: "")
    inputs.property("domainsDir", domains?.path ?: "")
    dependsOn(buildFaroCore)
}

// Resources made from the project's one copy of each file, so nothing is duplicated here:
// - Fira Code, the interface face of the web app and the iPhone app, from apps/ios/Faro/Fonts
//   (SIL OFL 1.1; the licence goes into the notices below);
// - the brand mark and wordmark, as vector drawables converted from assets/brand's SVGs (plain
//   filled paths: the viewBox and each path's fill and data are carried over unchanged).
val fontsDir = repoRoot.resolve("apps/ios/Faro/Fonts")
val brandDir = repoRoot.resolve("assets/brand")
abstract class FaroResTask : DefaultTask() {
    @get:InputDirectory abstract val fonts: DirectoryProperty
    @get:InputDirectory abstract val brand: DirectoryProperty
    @get:OutputDirectory abstract val outDir: DirectoryProperty

    @TaskAction
    fun run() {
        val out = outDir.get().asFile
        out.deleteRecursively()
        val font = out.resolve("font").apply { mkdirs() }
        for ((src, dst) in listOf(
            "FiraCode-Regular.ttf" to "fira_code_regular.ttf",
            "FiraCode-Medium.ttf" to "fira_code_medium.ttf",
            "FiraCode-SemiBold.ttf" to "fira_code_semibold.ttf",
        )) {
            fonts.get().asFile.resolve(src).copyTo(font.resolve(dst))
        }
        val drawable = out.resolve("drawable").apply { mkdirs() }
        for ((src, dst) in listOf("faro-icon.svg" to "faro_mark.xml", "faro-wordmark.svg" to "faro_wordmark.xml")) {
            drawable.resolve(dst).writeText(vector(brand.get().asFile.resolve(src).readText()))
        }
    }

    private fun vector(svg: String): String {
        val box = Regex("""viewBox="([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+)"""").find(svg)
            ?: throw GradleException("no viewBox in a brand SVG")
        val (w, h) = box.groupValues[3] to box.groupValues[4]
        val paths = Regex("""<path fill="(#[0-9A-Fa-f]{6})" d="([^"]+)"""").findAll(svg).map {
            "    <path android:fillColor=\"${it.groupValues[1]}\" android:pathData=\"${it.groupValues[2]}\" />"
        }.toList()
        if (paths.isEmpty()) throw GradleException("no paths in a brand SVG")
        val height = 24.0 * h.toDouble() / w.toDouble()
        return buildString {
            appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
            appendLine("<!-- Generated from assets/brand by the app's build. Don't edit. -->")
            appendLine("<vector xmlns:android=\"http://schemas.android.com/apk/res/android\"")
            appendLine("    android:width=\"24dp\" android:height=\"${"%.2f".format(Locale.ROOT, height)}dp\"")
            appendLine("    android:viewportWidth=\"$w\" android:viewportHeight=\"$h\">")
            paths.forEach { appendLine(it) }
            appendLine("</vector>")
        }
    }
}
// The directory is named `res` on purpose. Paparazzi (1.3.5) rewrites androidx's font loader for the
// screenshot tests so that it takes a font whose path has "res/" in it, where Android has "res/" at
// the start. On Windows a path's folders are joined with "\", so only the last folder, which Paparazzi
// joins to the file with "/", can give it that: ".../faro-res/res/font/fira_code_regular.ttf". With
// any other name every screenshot test fails there with "Could not load font". Paparazzi 2.0.0-alpha04
// drops the check (cashapp/paparazzi#2074); until the app uses it, keep the name.
val faroRes = layout.buildDirectory.dir("generated/faro-res/res")
val prepareFaroRes = tasks.register<FaroResTask>("prepareFaroRes") {
    fonts.set(fontsDir)
    brand.set(brandDir)
    outDir.set(faroRes)
}

android {
    namespace = "org.faro_project.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.faro_project.android"
        minSdk = 30
        targetSdk = 35
        versionCode = 14
        versionName = "0.8.0-beta.1"
        // The Rust core is built for these.
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures { compose = true }

    testOptions {
        // Paparazzi renders the screens in the unit-test JVM.
        unitTests.all { it.maxHeapSize = "1g" }
    }

    sourceSets.getByName("main") {
        jniLibs.srcDir(faroGenerated.map { it.dir("jniLibs") })
        java.srcDir(faroGenerated.map { it.dir("kotlin") })
        assets.srcDir(faroAssets)
        res.srcDir(faroRes)
    }

    packaging {
        // The Rust library carries no debug symbols we ship; keep it as built.
        jniLibs.keepDebugSymbols += "**/libfaro_android.so"
        // JNA loads libfaro_android.so by name; have the installer unpack the libraries.
        jniLibs.useLegacyPackaging = true
    }

    lint {
        // Lint needs the generated sources; the unit tests and the build are the CI gate.
        abortOnError = false
    }
}

kotlin {
    compilerOptions { jvmTarget.set(JvmTarget.JVM_17) }
}

// The generated Kotlin, the .so and the generated resources must exist before anything compiles,
// merges resources or packages.
tasks.named("preBuild") { dependsOn(buildFaroCore, prepareFaroRes) }
tasks.withType<KotlinCompile>().configureEach { dependsOn(buildFaroCore) }
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("Assets") }.configureEach { dependsOn(prepareFaroAssets) }
// Paparazzi's unit tests read the merged assets too.
tasks.withType<Test>().configureEach { dependsOn(prepareFaroAssets) }

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui.tooling.preview)
    // Scanning the enrollment QR code (AND-5): CameraX's preview and frames, ZXing's decoder.
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    // UniFFI's Kotlin bindings use JNA; on Android it is the AAR (it carries libjnidispatch.so).
    implementation(libs.jna.get().let { "${it.module}:${it.versionConstraint.requiredVersion}@aar" })
    testImplementation(libs.junit)
}
