package dev.mdp.ffi

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * Keeps the app's process, and so the node's Rust threads, alive while the
 * app is in the background. It does no work itself: the node runs in the
 * process already. Type `specialUse` (a peer-to-peer endpoint fits no other
 * type), with a persistent notification whose title the app chooses.
 *
 * Not sticky: if the system kills the process, the service does not come
 * back without the app, which is what starts the node.
 *
 * Doze still applies: with the screen off the CPU may sleep.
 */
class MdpEndpointService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
    } else {
      0
    }
    ServiceCompat.startForeground(this, NOTIFICATION_ID, notification(intent?.getStringExtra(TITLE) ?: DEFAULT_TITLE), type)
    return START_NOT_STICKY
  }

  private fun notification(title: String) = NotificationCompat.Builder(this, ensureChannel())
    .setContentTitle(title)
    .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
    .setOngoing(true)
    .setPriority(NotificationCompat.PRIORITY_LOW)
    .setContentIntent(openApp())
    .build()

  private fun ensureChannel(): String {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val channel = NotificationChannel(CHANNEL_ID, "Connection", NotificationManager.IMPORTANCE_LOW)
      getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }
    return CHANNEL_ID
  }

  private fun openApp(): PendingIntent? {
    val launch = packageManager.getLaunchIntentForPackage(packageName) ?: return null
    return PendingIntent.getActivity(this, 0, launch, PendingIntent.FLAG_IMMUTABLE)
  }

  companion object {
    private const val CHANNEL_ID = "mdp-endpoint"
    private const val NOTIFICATION_ID = 0x6d6470
    private const val TITLE = "title"
    private const val DEFAULT_TITLE = "MDP endpoint running"

    /** Starts the service; starting it again only sets the title. */
    fun start(context: Context, title: String?) {
      ContextCompat.startForegroundService(context, Intent(context, MdpEndpointService::class.java).putExtra(TITLE, title))
    }

    /** Stops the service and removes its notification: the node has stopped for good. */
    fun stop(context: Context) {
      context.stopService(Intent(context, MdpEndpointService::class.java))
    }
  }
}
