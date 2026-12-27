package dev.mdp.ffi

import android.content.Context
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.WritableArray
import com.facebook.react.bridge.WritableMap
import com.facebook.react.module.annotations.ReactModule
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

/**
 * What an MDP endpoint needs from Android and cannot get from Rust alone.
 *
 * - Where the pair store lives: `noBackupFilesDir/mdp`. Android never backs up
 *   `noBackupFilesDir`, and a pair record restored from a backup would reuse
 *   counters and break the pair. The store directory itself is NOT created
 *   here: the store creates it, with mode 0700.
 * - A settings file of the app's own, outside the store, replaced whole.
 * - When the default network changes, so the node can re-probe its address
 *   at once instead of waiting for its own 2 s probe.
 * - The foreground service that keeps the process, and so the node, alive
 *   in the background ([MdpEndpointService]).
 * - The QR decoder on a still image ([QrBytes]); the live scanner is
 *   [MdpScannerView].
 */
@ReactModule(name = NativeMdpPlatformSpec.NAME)
class MdpPlatformModule(private val context: ReactApplicationContext) : NativeMdpPlatformSpec(context) {
  private var networkCallback: ConnectivityManager.NetworkCallback? = null

  private val connectivity: ConnectivityManager
    get() = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

  override fun getPaths(): WritableMap = Arguments.createMap().apply {
    val storeRoot = context.noBackupFilesDir
    putString("storeDir", File(storeRoot, "mdp").absolutePath)
    putString("storeRoot", storeRoot.absolutePath)
    putString("settingsDir", settingsDir().absolutePath)
  }

  // Read with the atomic reader, which also recovers the backup an
  // interrupted write can leave (`.bak`). Null only when neither the file
  // nor that backup exists (checked, not assumed: `File.exists()` is also
  // false for a path it may not look at); any other failure throws.
  override fun readSettings(): String? {
    val file = settingsFile()
    return try {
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
  override fun writeSettings(text: String): Boolean {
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
    return true
  }

  override fun startEndpointService(title: String?): Boolean {
    MdpEndpointService.start(context, title)
    return true
  }

  override fun stopEndpointService() = MdpEndpointService.stop(context)

  override fun decodeQrImage(path: String): WritableArray? {
    val bitmap = BitmapFactory.decodeFile(path) ?: throw IllegalArgumentException("not an image: $path")
    val bytes = QrBytes.decode(bitmap) ?: return null
    return Arguments.createArray().apply { bytes.forEach { pushInt(it.toInt() and 0xff) } }
  }

  override fun getNetworkType(): String = transportOf(connectivity.getNetworkCapabilities(connectivity.activeNetwork))

  @Synchronized
  override fun startWatchingNetwork() {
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

  @Synchronized
  override fun stopWatchingNetwork() {
    networkCallback?.let { runCatching { connectivity.unregisterNetworkCallback(it) } }
    networkCallback = null
  }

  override fun invalidate() {
    stopWatchingNetwork()
    super.invalidate()
  }

  private fun report(reason: String, network: Network?) {
    val type = if (network == null) "none" else transportOf(connectivity.getNetworkCapabilities(network))
    emitOnNetworkChange(Arguments.createMap().apply {
      putString("reason", reason)
      putString("networkType", type)
    })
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

  private fun transportOf(caps: NetworkCapabilities?): String = when {
    caps == null -> "none"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
    else -> "other"
  }
}
