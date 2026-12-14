package org.faro_project.android

import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.BinaryBitmap
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Reads the enrollment QR code from the camera (AND-5). The decoder is ZXing's core; CameraX gives
 * the preview and the frames. A frame is decoded and dropped: none is kept, saved or logged, and
 * nothing the code says is logged. The camera is bound to the screen's lifecycle and unbound when
 * the scanner leaves, so its light goes off with the screen.
 */
object QrDecoder {
    private val hints = mapOf(
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
    )

    /**
     * The text of a QR code in a camera frame's luminance plane ([rowStride] bytes a row, [width] by
     * [height] pixels), or null. A code shown light on dark (a web page in dark mode) is read too.
     */
    fun decode(luma: ByteArray, rowStride: Int, width: Int, height: Int): String? {
        val source = PlanarYUVLuminanceSource(luma, rowStride, height, 0, 0, width, height, false)
        for (candidate in listOf(source, source.invert())) {
            try {
                // A new reader for each try: ZXing's reader keeps state from the last decode.
                return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(candidate)), hints).text
            } catch (_: NotFoundException) {
                // No code in this frame, or not in this polarity.
            } catch (_: com.google.zxing.ChecksumException) {
            } catch (_: com.google.zxing.FormatException) {
            }
        }
        return null
    }
}

/**
 * A camera preview that calls [onLink] once with the first `faro://enroll` link it sees. The picture
 * fills [modifier]'s size, cropped at the edges. The whole picture is searched, not only its middle.
 */
@Composable
fun QrScannerView(modifier: Modifier, onLink: (String) -> Unit, onError: () -> Unit) {
    val owner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor { r -> Thread(r, "faro-qr").apply { isDaemon = true } } }
    val done = remember { AtomicBoolean(false) }
    val provider = remember { arrayOfNulls<ProcessCameraProvider>(1) }
    DisposableEffect(owner) {
        onDispose {
            // The camera light goes off with the scanner, not at some later garbage collection.
            provider[0]?.unbindAll()
            executor.shutdownNow()
        }
    }
    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            val view = PreviewView(ctx).apply {
                // A TextureView: it is drawn with the rest of the screen, so the frame and the words
                // over the picture stay over it while the screen comes and goes.
                implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                scaleType = PreviewView.ScaleType.FILL_CENTER
            }
            val future = ProcessCameraProvider.getInstance(ctx)
            future.addListener({
                try {
                    val cameras = future.get()
                    provider[0] = cameras
                    val preview = Preview.Builder().build().also { it.setSurfaceProvider(view.surfaceProvider) }
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                    analysis.setAnalyzer(executor) { image -> analyze(image, done, onLink) }
                    cameras.unbindAll()
                    cameras.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                } catch (_: Exception) {
                    // No camera, or it is in use: the link and the code still work.
                    onError()
                }
            }, ContextCompat.getMainExecutor(ctx))
            view
        },
    )
}

private fun analyze(image: ImageProxy, done: AtomicBoolean, onLink: (String) -> Unit) {
    try {
        if (done.get()) return
        val plane = image.planes[0]
        val buffer = plane.buffer
        val luma = ByteArray(buffer.remaining())
        buffer.get(luma)
        try {
            val link = QrDecoder.decode(luma, plane.rowStride, image.width, image.height)
                ?.let(EnrollLink::fromQr)
            if (link != null && done.compareAndSet(false, true)) onLink(link)
        } finally {
            luma.fill(0)
        }
    } finally {
        image.close()
    }
}
