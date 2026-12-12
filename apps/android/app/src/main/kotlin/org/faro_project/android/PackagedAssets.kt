package org.faro_project.android

import android.content.Context
import java.io.File
import java.io.IOException
import java.io.InputStream

/**
 * What the APK carries for the Rust core, put there by the build when it is given the directory:
 * the image model (assets/model/opennsfw/, -Pfaro.modelDir) and the domain list (assets/domains/,
 * -Pfaro.domainsDir). Each is copied to app-private storage, where the core loads it
 * (<noBackupFilesDir>/faro/models/opennsfw/manifest.json and .../faro/domains/domains.manifest.json:
 * `MODEL_MANIFEST` and `DOMAINS_MANIFEST` in faro-android).
 */
class PackagedAssets private constructor(
    private val assetDir: String,
    private val targetDir: String,
    /** The manifest last, so it only appears once the rest is whole. */
    private val files: List<String>,
) {
    /** Whether this APK was built with it. The core then treats a missing or changed copy as tamper. */
    fun isPackaged(context: Context): Boolean = try {
        context.assets.open("$assetDir/${files.last()}").close()
        true
    } catch (_: IOException) {
        false
    }

    /**
     * Copies the packaged files to [dir] (the directory the core is opened on) when a file is missing
     * or differs from the APK's. A copy that fails is left for the core to report: it checks the
     * files itself. Returns [isPackaged].
     */
    fun install(context: Context, dir: File): Boolean {
        if (!isPackaged(context)) return false
        val target = File(dir, targetDir)
        try {
            target.mkdirs()
            for (name in files) {
                val dest = File(target, name)
                if (sameAsAsset(context, "$assetDir/$name", dest)) continue
                val part = File(target, "$name.part")
                context.assets.open("$assetDir/$name").use { input ->
                    part.outputStream().use { input.copyTo(it) }
                }
                if (!part.renameTo(dest)) {
                    dest.delete()
                    if (!part.renameTo(dest)) throw IOException("cannot replace $dest")
                }
            }
        } catch (e: IOException) {
            android.util.Log.e("faro", "cannot copy $assetDir: ${e.message}")
        }
        return true
    }

    companion object {
        /** The domain list the core loads (packaged, or later installed over the signed channel), or null if there is none. */
        fun domainsManifestPath(context: Context): String? =
            File(File(context.noBackupFilesDir, "faro"), "domains/domains.manifest.json").takeIf { it.isFile }?.path

        val MODEL = PackagedAssets("model/opennsfw", "models/opennsfw", listOf("opennsfw-int8.onnx", "manifest.json"))
        val DOMAINS = PackagedAssets("domains", "domains", listOf("domains.bin", "domains.manifest.json"))

        private fun sameAsAsset(context: Context, asset: String, file: File): Boolean {
            if (!file.isFile) return false
            return context.assets.open(asset).use { a -> file.inputStream().use { f -> sameBytes(a, f) } }
        }

        internal fun sameBytes(a: InputStream, b: InputStream): Boolean {
            val x = ByteArray(64 * 1024)
            val y = ByteArray(64 * 1024)
            while (true) {
                val n = a.readFill(x)
                val m = b.readFill(y)
                if (n != m || !x.copyOf(n).contentEquals(y.copyOf(m))) return false
                if (n == 0) return true
            }
        }

        private fun InputStream.readFill(buf: ByteArray): Int {
            var n = 0
            while (n < buf.size) {
                val r = read(buf, n, buf.size - n)
                if (r < 0) break
                n += r
            }
            return n
        }
    }
}

/** The licences and notices the build put in assets/notices: ONNX Runtime's, the model's and the domain list's. */
object NoticeAssets {
    fun text(context: Context): String {
        val names = try {
            context.assets.list("notices")?.sorted().orEmpty()
        } catch (_: IOException) {
            emptyList()
        }
        return names.joinToString("\n\n\n") { name ->
            val body = try {
                context.assets.open("notices/$name").bufferedReader().use { it.readText() }
            } catch (_: IOException) {
                ""
            }
            "== $name ==\n\n$body"
        }
    }
}
