package dev.mdp.ffi

import android.util.Log
import android.widget.FrameLayout
import androidx.camera.core.CameraSelector
import androidx.camera.core.CameraState
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.Observer
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.WritableMap
import com.facebook.react.uimanager.ThemedReactContext
import com.facebook.react.uimanager.UIManagerHelper
import com.facebook.react.uimanager.events.Event
import com.google.zxing.PlanarYUVLuminanceSource
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * A live camera preview that reads QR codes and reports the raw bytes of
 * each one's byte segment as `onScan({ bytes })` ([QrBytes]).
 *
 * The camera runs while the view is on screen and stops when it leaves. The
 * camera permission must already be granted (the app asks first). A code
 * seen again in a row is reported once. A camera that cannot start is
 * reported as `onCameraError()`, with nothing else (no frame, no text): when
 * binding fails, and when CameraX reports a critical error while opening or
 * running it (disabled by policy, a fatal error, do not disturb).
 */
class MdpScannerView(private val react: ThemedReactContext) : FrameLayout(react) {

  private val preview = PreviewView(context).apply {
    // A TextureView: it composes correctly inside React Native's view tree.
    implementationMode = PreviewView.ImplementationMode.COMPATIBLE
    layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT)
  }
  private var camera: ProcessCameraProvider? = null
  private var analysis: ExecutorService? = null
  private var lastScan: ByteArray? = null
  /** Stops watching the camera's state, on detach. */
  private var unwatch: (() -> Unit)? = null

  // React Native sizes this view but not what is in it.
  override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) = fill()

  // What the preview adds later (its texture) asks for a layout that React Native would not do.
  override fun requestLayout() {
    super.requestLayout()
    post(::fill)
  }

  private fun fill() {
    preview.measure(MeasureSpec.makeMeasureSpec(width, MeasureSpec.EXACTLY), MeasureSpec.makeMeasureSpec(height, MeasureSpec.EXACTLY))
    preview.layout(0, 0, width, height)
  }

  private fun emit(name: String, data: WritableMap = Arguments.createMap()) {
    val surface = UIManagerHelper.getSurfaceId(this)
    UIManagerHelper.getEventDispatcherForReactTag(react, id)?.dispatchEvent(ScannerEvent(surface, id, name, data))
  }

  private class ScannerEvent(surface: Int, view: Int, private val name: String, private val data: WritableMap) :
    Event<ScannerEvent>(surface, view) {
    override fun getEventName() = name

    override fun canCoalesce() = false

    override fun getEventData() = data
  }

  init {
    addView(preview)
  }

  override fun onAttachedToWindow() {
    super.onAttachedToWindow()
    val owner = react.currentActivity as? LifecycleOwner
    if (owner == null) {
      emit("topCameraError")
      return
    }
    val executor = Executors.newSingleThreadExecutor().also { analysis = it }
    val future = ProcessCameraProvider.getInstance(context)
    future.addListener({
      if (analysis !== executor) return@addListener // Detached meanwhile.
      try {
        val provider = future.get().also { camera = it }
        val shown = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
        val frames = ImageAnalysis.Builder()
          .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
          .build()
          .also { it.setAnalyzer(executor, ::read) }
        provider.unbindAll()
        val bound = provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, shown, frames)
        // The camera opens after binding returns: a critical error there is a camera that cannot start.
        val states = bound.cameraInfo.cameraState
        val watcher = Observer<CameraState> { state ->
          val error = state.error
          if (error != null && error.type == CameraState.ErrorType.CRITICAL) {
            Log.w("MdpScannerView", "camera not started: error ${error.code}")
            emit("topCameraError")
          }
        }
        states.observe(owner, watcher)
        unwatch = { states.removeObserver(watcher) }
      } catch (e: Exception) {
        // No usable back camera: no preview and no scan; typing the text still works.
        Log.w("MdpScannerView", "camera not started: ${e.message}")
        emit("topCameraError")
      }
    }, ContextCompat.getMainExecutor(context))
  }

  override fun onDetachedFromWindow() {
    unwatch?.invoke()
    unwatch = null
    camera?.unbindAll()
    camera = null
    analysis?.shutdown()
    analysis = null
    super.onDetachedFromWindow()
  }

  /** One camera frame: its luminance (the Y plane) is all a QR reader needs. */
  private fun read(image: ImageProxy) {
    image.use {
      val plane = it.planes[0]
      val stride = plane.rowStride
      val data = ByteArray(stride * it.height)
      plane.buffer.get(data, 0, minOf(data.size, plane.buffer.remaining()))
      val source = PlanarYUVLuminanceSource(data, stride, it.height, 0, 0, it.width, it.height, false)
      val bytes = QrBytes.decode(source) ?: return
      if (bytes.contentEquals(lastScan)) return
      lastScan = bytes
      post {
        val list = Arguments.createArray().apply { bytes.forEach { b -> pushInt(b.toInt() and 0xff) } }
        emit("topScan", Arguments.createMap().apply { putArray("bytes", list) })
      }
    }
  }
}
