package com.bpb.smtp

import android.content.Context
import android.util.Log
import com.bpb.CoreLog

/** SMTP tunnel logging: logcat plus the app's Xray log page (see CoreLog). */
object SmtpLog {
    private const val TAG = "SmtpTunnel"

    @Volatile
    var appContext: Context? = null

    fun log(message: String) {
        Log.i(TAG, message)
        appContext?.let { context ->
            try {
                CoreLog.append(context, CoreLog.XRAY, "[SMTP] $message")
            } catch (_: Exception) {
                // Logging must never break the tunnel.
            }
        }
    }
}
