package dev.mdp.platform

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import androidx.core.content.FileProvider
import androidx.core.os.bundleOf
import expo.modules.kotlin.Promise
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * The Android side of `mdp-platform`: what the MDP endpoint needs from the
 * platform and cannot get from Rust alone.
 *
 * - Where the pair store lives: `noBackupFilesDir/mdp`. Android never backs up
 *   `noBackupFilesDir`, and a pair record restored from a backup would reuse
 *   counters and break the pair. The store directory itself is NOT created
 *   here: the store creates it, with mode 0700.
 * - Where the app keeps its own settings (peer names, holder choices):
 *   `filesDir/settings`, outside the store.
 * - The settings file itself (`settings.json` in the settings directory),
 *   read and replaced whole.
 * - When the default network changes, so the node can re-probe its address
 *   at once instead of waiting for its own 2 s probe.
 * - The foreground service that keeps the process, and so the node, alive
 *   in the background ([MdpEndpointService]).
 * - A QR scanner view that reports raw bytes ([MdpScannerView]), and the
 *   same decoder on a still image, to test it ([QrBytes]).
 * - Sharing an exported event log as a file through the share sheet.
 * - The file bearer (spec 06, "A file"): a datagram's packet shared as a
 *   file through the share sheet ([shareDatagram]), and a file picked with
 *   the system's document picker read for the node ([pickFile]).
 *
 * Only logs and datagram files go through the share sheet: a pairing
 * payload never leaves the device by any network or share path (spec 01,
 * "The channel"); a datagram file may (spec 06, "A file").
 */
class MdpPlatformModule : Module() {
  private var networkCallback: ConnectivityManager.NetworkCallback? = null

  /**
   * The caller of [pickFile], from the picker's launch until the file picked
   * is read (or the read is given up): one at a time. Set on the module's
   * queue, cleared on the main thread or the reading thread: under this
   * module's lock.
   */
  private var picking: Promise? = null

  /** Cancels the read of a picked file while it runs (at its time limit, or when the module goes). */
  private var reading: CancellationSignal? = null

  private val context: Context
    get() = appContext.reactContext ?: throw Exceptions.ReactContextLost()

  private val connectivity: ConnectivityManager
    get() = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

  override fun definition() = ModuleDefinition {
    Name("MdpPlatform")

    Events(NETWORK_CHANGE)

    Function("getPaths") {
      val storeRoot = context.noBackupFilesDir
      mapOf(
        "storeDir" to File(storeRoot, "mdp").absolutePath,
        "storeRoot" to storeRoot.absolutePath,
        "settingsDir" to settingsDir().absolutePath,
      )
    }

    // Read with the atomic reader, which also recovers the backup an
    // interrupted write can leave (`.bak`). Null only when neither the file
    // nor that backup exists (checked, not assumed: `File.exists()` is also
    // false for a path it may not look at); any other failure throws.
    Function("readSettings") {
      val file = settingsFile()
      try {
        file.readFully().toString(Charsets.UTF_8)
      } catch (e: FileNotFoundException) {
        if (absent(file.baseFile) && absent(File("${file.baseFile.path}.bak"))) null else throw e
      }
    }

    // The platform's atomic write (`AtomicFile`): written to a temporary
    // file, synced, then renamed over the old one, so a crash leaves the old
    // settings or the new ones, never half of them. `finishWrite` reports no
    // failure (a failed sync or rename is only logged) and does not sync the
    // directory, so each step is checked here: the new file synced first
    // (a failure throws), the file then read back as written (the rename
    // done), and the directories synced (the rename kept through a power
    // loss): the settings directory, which holds the rename, and the two
    // above it, which hold the entries of the settings directory and of
    // `filesDir`: `mkdirs()` and Android create those without a sync, on
    // this run or an earlier one whose sync may have failed. The write
    // counts only when all of it holds; anything else throws, and the app
    // takes the settings as not saved (and the file's content as unknown:
    // the rename may be done already). What a write that returned left is
    // on disk for good, as long as the storage honours `fsync`.
    Function("writeSettings") { text: String ->
      val file = settingsFile()
      val bytes = text.toByteArray(Charsets.UTF_8)
      val out = file.startWrite()
      try {
        out.write(bytes)
        out.fd.sync()
        file.finishWrite(out)
      } catch (e: Exception) {
        file.failWrite(out)
        throw e
      }
      if (!file.readFully().contentEquals(bytes)) throw IOException("the settings file was not replaced")
      val dir = file.baseFile.parentFile ?: throw IOException("the settings file has no directory")
      for (each in listOf(dir, context.filesDir, context.filesDir.parentFile ?: throw IOException("filesDir has no parent"))) {
        syncDirectory(each)
      }
    }

    Function("startEndpointService") {
      MdpEndpointService.start(context)
    }

    Function("stopEndpointService") {
      MdpEndpointService.stop(context)
    }

    // A file of JSON lines in `cache/logs`, offered to the share sheet. Only
    // the export being shared stays there: message history is memory only.
    // An earlier export that cannot be removed stops this one.
    Function("shareLog") { fileName: String, text: String ->
      val dir = File(context.cacheDir, "logs").apply { mkdirs() }
      val old = dir.listFiles() ?: error("cannot list the exported logs")
      for (f in old) check(f.delete()) { "cannot remove the previous export" }
      val file = File(dir, File(fileName).name).apply { writeText(text, Charsets.UTF_8) }
      val uri = FileProvider.getUriForFile(context, "${context.packageName}.mdp.logs", file)
      val send = Intent(Intent.ACTION_SEND)
        .setType("text/plain")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .putExtra(Intent.EXTRA_SUBJECT, file.name)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
      val chooser = Intent.createChooser(send, "Export the event log")
      val activity = appContext.currentActivity
      if (activity != null) activity.startActivity(chooser)
      else context.startActivity(chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }

    // Spec 06, "A file": the packet is the whole content of one new file
    // (no header, no line ending) in `cache/datagrams`, offered to the share
    // sheet. The name is random and means nothing (the spec assigns none, and
    // a reader never uses it). Returns the name, for the app's log. The file
    // is created new, never over another (several packets are several
    // files); one not fully written is removed before anything is shared.
    Function("shareDatagram") { packet: List<Int> ->
      val dir = File(context.cacheDir, "datagrams").apply { mkdirs() }
      val file = generateSequence { File(dir, randomName()) }.first { it.createNewFile() }
      try {
        file.outputStream().use { out ->
          out.write(ByteArray(packet.size) { packet[it].toByte() })
          out.flush()
          out.fd.sync()
        }
      } catch (e: Exception) {
        file.delete()
        throw e
      }
      val uri = FileProvider.getUriForFile(context, "${context.packageName}.mdp.logs", file)
      val send = Intent(Intent.ACTION_SEND)
        .setType("application/octet-stream")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
      val chooser = Intent.createChooser(send, "Send the datagram file")
      val activity = appContext.currentActivity
      if (activity != null) activity.startActivity(chooser)
      else context.startActivity(chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
      file.name
    }

    // The system's document picker; resolves with the first 1201 bytes of the
    // file picked (spec 06 rule 2: enough to tell a packet from a longer
    // file), or null if none was picked. The file is opened for reading only
    // and never changed, moved or deleted (rule 8). One file at a time: a
    // second call while a picker is open or its file is being read is
    // refused, so an answer can only go to the caller whose picker gave it,
    // and a stalled provider holds one reading thread at most. A read that
    // has not ended within READ_TIMEOUT_MS is rejected then, and cancelled
    // (the file is closed under it); bytes that come later are dropped. The
    // refusal of other calls lasts until the reading thread ends: if the
    // provider ignores the cancellation, until it returns or the process ends.
    AsyncFunction("pickFile") { promise: Promise ->
      val activity = appContext.currentActivity
      if (activity == null) {
        promise.reject("ERR_NO_ACTIVITY", "no activity to show the document picker", null)
        return@AsyncFunction
      }
      synchronized(this@MdpPlatformModule) {
        if (picking != null) {
          promise.reject("ERR_PICK_BUSY", "a file is already being opened", null)
          return@AsyncFunction
        }
        picking = promise
      }
      val open = Intent(Intent.ACTION_OPEN_DOCUMENT)
        .addCategory(Intent.CATEGORY_OPENABLE)
        .setType("*/*")
      try {
        activity.startActivityForResult(open, PICK_FILE)
      } catch (e: Exception) {
        synchronized(this@MdpPlatformModule) { picking = null }
        promise.reject("ERR_PICK", "cannot show the document picker: ${e.message}", e)
      }
    }

    OnActivityResult { _, payload ->
      if (payload.requestCode != PICK_FILE) return@OnActivityResult
      val promise = synchronized(this@MdpPlatformModule) { picking } ?: return@OnActivityResult
      val uri = payload.data?.data
      if (payload.resultCode != Activity.RESULT_OK || uri == null) {
        synchronized(this@MdpPlatformModule) { picking = null }
        promise.resolve(null)
        return@OnActivityResult
      }
      // Read off the main thread: a cloud-backed provider may download the file first.
      val resolver = context.contentResolver
      val cancel = CancellationSignal()
      synchronized(this@MdpPlatformModule) { reading = cancel }
      // The caller is answered once: by the read, or at the time limit, whichever is first.
      val answered = AtomicBoolean(false)
      val timer = Handler(Looper.getMainLooper())
      val timeUp = Runnable {
        if (answered.compareAndSet(false, true)) {
          promise.reject("ERR_READ", "cannot read the file: not read within ${READ_TIMEOUT_MS / 1000} s", null)
        }
        cancelOffMainThread(cancel)
      }
      timer.postDelayed(timeUp, READ_TIMEOUT_MS)
      thread(name = "mdp-pick-file") {
        try {
          // A picked document is openable (CATEGORY_OPENABLE): it can be read as
          // a stream, not always as a whole-file descriptor. A provider may give
          // a part of a larger file, which openFileDescriptor refuses; the asset
          // stream reads exactly the document, whole file or part (spec 06
          // rule 3: two files with the same content are treated alike). The
          // signal cancels a provider still opening it.
          val content = resolver.openAssetFileDescriptor(uri, "r", cancel)?.use { asset ->
            asset.createInputStream().use { input ->
              // Closing the stream ends a read blocked in it.
              cancel.setOnCancelListener { runCatching { input.close() } }
              val buffer = ByteArray(READ_LIMIT)
              var filled = 0
              while (filled < READ_LIMIT) {
                val n = input.read(buffer, filled, READ_LIMIT - filled)
                if (n < 0) break
                filled += n
              }
              buffer.copyOf(filled)
            }
          } ?: throw IllegalStateException("the file could not be opened")
          if (cancel.isCanceled) throw IllegalStateException("the read was cancelled")
          if (answered.compareAndSet(false, true)) promise.resolve(content.map { it.toInt() and 0xff })
        } catch (e: Exception) {
          if (answered.compareAndSet(false, true)) {
            val why = if (cancel.isCanceled) "the app closed it" else e.message
            promise.reject("ERR_READ", "cannot read the file: $why", e)
          }
        } finally {
          timer.removeCallbacks(timeUp)
          synchronized(this@MdpPlatformModule) {
            reading = null
            picking = null
          }
        }
      }
    }

    // The QR decoder on an image file: the bytes of its byte segment, or null.
    Function("decodeQrImage") { path: String ->
      val bitmap = BitmapFactory.decodeFile(path) ?: throw IllegalArgumentException("not an image: $path")
      QrBytes.decode(bitmap)?.map { it.toInt() and 0xff }
    }

    View(MdpScannerView::class) {
      Events("onScan", "onCameraError")
    }

    Function("getNetworkType") {
      transportOf(connectivity.getNetworkCapabilities(connectivity.activeNetwork))
    }

    OnStartObserving(NETWORK_CHANGE) {
      startWatchingNetwork()
    }

    OnStopObserving(NETWORK_CHANGE) {
      stopWatchingNetwork()
    }

    OnDestroy {
      stopWatchingNetwork()
      synchronized(this@MdpPlatformModule) { reading }?.let { cancelOffMainThread(it) }
    }
  }

  private fun randomName(): String {
    val bytes = ByteArray(8).also { SecureRandom().nextBytes(it) }
    return bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
  }

  /**
   * Cancels a read on a thread of its own: cancelling calls into the provider
   * and closes the stream, either of which may block, and the caller (the
   * time limit's main-thread callback, or the module's teardown) must not
   * wait for it. Cancelling twice is harmless (`CancellationSignal`).
   */
  private fun cancelOffMainThread(signal: CancellationSignal) {
    thread(name = "mdp-pick-cancel") { signal.cancel() }
  }

  /** Syncs a directory, so a rename in it survives a power loss; a failure throws (`ErrnoException`). */
  private fun syncDirectory(dir: File) {
    val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
    try {
      Os.fsync(fd)
    } finally {
      Os.close(fd)
    }
  }

  private fun settingsDir() = File(context.filesDir, "settings").apply { mkdirs() }

  private fun settingsFile() = AtomicFile(File(settingsDir(), "settings.json"))

  /** Whether `file` is known not to exist (ENOENT); a path that cannot be looked at throws. */
  private fun absent(file: File): Boolean =
    try {
      Os.stat(file.path)
      false
    } catch (e: ErrnoException) {
      if (e.errno == OsConstants.ENOENT) true else throw e
    }

  private fun startWatchingNetwork() {
    if (networkCallback != null) return
    val callback = object : ConnectivityManager.NetworkCallback() {
      override fun onAvailable(network: Network) = report("available", network)

      override fun onLost(network: Network) = report("lost", null)

      override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
        report("linkPropertiesChanged", network)
    }
    connectivity.registerDefaultNetworkCallback(callback)
    networkCallback = callback
  }

  private fun stopWatchingNetwork() {
    networkCallback?.let { runCatching { connectivity.unregisterNetworkCallback(it) } }
    networkCallback = null
  }

  private fun report(reason: String, network: Network?) {
    val type = if (network == null) "none" else transportOf(connectivity.getNetworkCapabilities(network))
    sendEvent(NETWORK_CHANGE, bundleOf("reason" to reason, "networkType" to type))
  }

  private fun transportOf(caps: NetworkCapabilities?): String = when {
    caps == null -> "none"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
    else -> "other"
  }

  private companion object {
    const val NETWORK_CHANGE = "onNetworkChange"
    const val PICK_FILE = 0x6d64
    /** One more than the largest packet (1200 bytes): spec 06, rule 2. */
    const val READ_LIMIT = 1201
    /** How long the read of a picked file may take before it is cancelled. */
    const val READ_TIMEOUT_MS = 30_000L
  }
}
