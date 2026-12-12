package org.faro_project.android

import android.content.Context
import org.faro_project.core.FaroAndroid
import java.io.File

/**
 * The one [FaroAndroid] (the Rust core) of this process. [MonitorService] drives it; the activities
 * and receivers use the same instance. Creating it reads the state directory, so call [get] from a
 * worker thread.
 */
object FaroCore {
    private var instance: FaroAndroid? = null

    @Synchronized
    fun get(context: Context): FaroAndroid {
        instance?.let { return it }
        val app = context.applicationContext
        // Keys and the outbox live in app-private storage that is excluded from backups.
        val dir = File(app.noBackupFilesDir, "faro").apply { mkdirs() }
        val platform = AndroidPlatformBridge(app)
        // The packaged image model and domain list (if the APK has them) go where the core looks for
        // them before the core opens; the core treats either missing or changed from here on as tamper.
        val modelPackaged = PackagedAssets.MODEL.install(app, dir)
        val domainsPackaged = PackagedAssets.DOMAINS.install(app, dir)
        // A problem report left in the cache by a share that never came back is removed at every start.
        ReportFiles.cleanup(app)
        return FaroAndroid(dir.absolutePath, platform, modelPackaged, domainsPackaged).also { instance = it }
    }
}
