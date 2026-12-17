package df.root;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.util.Log;

import java.io.File;

/**
 * Runs the boot exploit inside a foreground service so the process gets a low
 * oom_score_adj and is not killed by LMK while the system is still starting up.
 * Waits until the boot is completed and the system has settled before running
 * the exploit (running it during LOCKED_BOOT_COMPLETED makes it time out).
 */
public class BootService extends Service implements IReporter {
    private static final String TAG = "dfroot";
    private static final String CHANNEL_ID = "dfroot_boot";
    private static final int NOTIF_ID = 0x0df0;
    private static final int SETTLE_MS = 15000;
    private static final int MAX_ATTEMPTS = 1;
    private static final int RETRY_MS = 15000;
    private static volatile boolean sRunning = false;

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public void report(String msg) {
        Log.i(TAG, msg.trim());
    }

    private void goForeground() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            Notification.Builder b;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                if (nm != null) {
                    NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "DFRoot boot",
                            NotificationManager.IMPORTANCE_LOW);
                    ch.setShowBadge(false);
                    nm.createNotificationChannel(ch);
                }
                b = new Notification.Builder(this, CHANNEL_ID);
            } else {
                b = new Notification.Builder(this);
            }
            b.setContentTitle("DFRoot")
                    .setContentText("Avvio root in corso...")
                    .setSmallIcon(android.R.drawable.stat_notify_sync)
                    .setOngoing(true);
            startForeground(NOTIF_ID, b.build());
            Log.i(TAG, "bootsvc: foreground started");
        } catch (Throwable t) {
            Log.e(TAG, "bootsvc: startForeground failed", t);
        }
    }

    private static String systemProp(String key) {
        try {
            Class<?> cls = Class.forName("android.os.SystemProperties");
            Object v = cls.getMethod("get", String.class, String.class).invoke(null, key, "");
            return v instanceof String ? (String) v : "";
        } catch (Throwable t) {
            return "";
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (sRunning) {
            Log.i(TAG, "bootsvc: already running, ignoring duplicate start");
            return START_NOT_STICKY;
        }
        if (new File("/dev/df").exists()) {
            Log.i(TAG, "bootsvc: already hooked, stopping");
            stopSelf();
            return START_NOT_STICKY;
        }
        sRunning = true;
        goForeground();

        final Context deCtx = getApplicationContext().createDeviceProtectedStorageContext();
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        final PowerManager.WakeLock wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "dfroot:bootsvc");
        wl.acquire();
        new Thread(() -> {
            int rc = -1;
            try {
                // Wait for boot completed + settle: exploit during locked boot times out
                long deadline = System.currentTimeMillis() + 120000L;
                while (!"1".equals(systemProp("sys.boot_completed"))
                        && System.currentTimeMillis() < deadline) {
                    Thread.sleep(1000L);
                }
                Log.i(TAG, "bootsvc: boot_completed=" + systemProp("sys.boot_completed")
                        + ", waiting " + SETTLE_MS + "ms before exploit");
                Thread.sleep(SETTLE_MS);

                for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
                    if (new File("/dev/df").exists()) {
                        rc = 0;
                        break;
                    }
                    try {
                        rc = ExploitRunner.run(deCtx, this);
                        Log.i(TAG, "bootsvc: exploit rc=" + rc + " attempt=" + attempt);
                    } catch (Exception e) {
                        rc = -1;
                        Log.e(TAG, "bootsvc: exploit exception attempt=" + attempt, e);
                    }
                    if (rc == 0) break;
                    if (attempt < MAX_ATTEMPTS) Thread.sleep(RETRY_MS);
                }
                Log.i(TAG, "bootsvc: finished rc=" + rc);
            } catch (Throwable t) {
                Log.e(TAG, "bootsvc: fatal", t);
            } finally {
                try {
                    wl.release();
                } catch (Throwable ignored) {
                }
                sRunning = false;
                try {
                    stopForeground(true);
                } catch (Throwable ignored) {
                }
                stopSelf();
            }
        }, "dfroot-bootsvc").start();
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        sRunning = false;
        super.onDestroy();
    }
}
