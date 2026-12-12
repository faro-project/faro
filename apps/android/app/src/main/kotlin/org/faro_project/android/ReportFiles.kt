package org.faro_project.android

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import org.faro_project.core.ProblemReport
import java.io.File

/**
 * The problem report's file on disk (PARITY.md §6.5). Nothing is written until the member chooses
 * **Save and share**; then the zip goes to the app's cache, is handed to the share sheet through a
 * [FileProvider] with a read grant for that one file, and is deleted when the member is back, and
 * at the next start if it is more than an hour old.
 */
object ReportFiles {
    private const val DIR = "reports"
    const val MAX_AGE_MS = 60 * 60 * 1000L
    private val NAME = Regex("faro-report-[0-9A-Za-z-]+\\.zip")

    /** The core's name for the file, or a plain one if it ever isn't a plain name. */
    fun safeName(name: String): String = if (NAME.matches(name)) name else "faro-report.zip"

    fun isStale(lastModifiedMs: Long, nowMs: Long): Boolean = nowMs - lastModifiedMs > MAX_AGE_MS

    private fun dir(context: Context) = File(context.cacheDir, DIR)

    /** Writes [report]'s zip to the cache. Call from a worker thread. */
    fun write(context: Context, report: ProblemReport): File {
        val dir = dir(context).apply { mkdirs() }
        val file = File(dir, safeName(report.fileName))
        file.writeBytes(report.zip)
        return file
    }

    fun uri(context: Context, file: File): Uri =
        FileProvider.getUriForFile(context, authority(context), file)

    fun authority(context: Context) = "${context.packageName}.reports"

    /** The system share sheet for [file]: one read grant, for that one file. */
    fun shareIntent(context: Context, file: File, title: String): Intent {
        val uri = uri(context, file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/zip"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, file.name)
            // The grant has to reach the app the member picks through the chooser.
            clipData = ClipData.newRawUri(file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent.createChooser(send, title).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }

    /** Deletes the report files: all of them, or only the ones more than an hour old. */
    fun cleanup(context: Context, all: Boolean = false, now: Long = System.currentTimeMillis()) {
        dir(context).listFiles()?.forEach { f ->
            if (all || isStale(f.lastModified(), now)) f.delete()
        }
    }
}
