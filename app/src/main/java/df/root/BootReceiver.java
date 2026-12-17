package df.root;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.PowerManager;
import android.util.Log;

import java.io.File;

public class BootReceiver extends BroadcastReceiver implements IReporter {
    private static final String TAG = "dfroot";

    @Override
    public void report(String msg) {
        Log.i(TAG, msg.trim());
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (new File("/dev/df").exists()) {
            Log.i(TAG, "boot: already hooked, skipping");
            return;
        }
        String action = intent.getAction();
        if (!"android.intent.action.BOOT_COMPLETED".equals(action)) {
            Log.i(TAG, "boot: ignoring " + action);
            return;
        }
        if (new File("/dev/df").exists()) {
            Log.i(TAG, "boot: already hooked, skipping");
            return;
        }
        Log.i(TAG, "boot: " + action);
        try {
            // Use a foreground service so the process is not killed by LMK during boot
            Intent svc = new Intent(context, BootService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svc);
            } else {
                context.startService(svc);
            }
            Log.i(TAG, "boot: foreground service start requested");
        } catch (Throwable t) {
            Log.e(TAG, "boot: foreground service failed, fallback to thread", t);
            final Context deCtx = context.createDeviceProtectedStorageContext();
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            PowerManager.WakeLock wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "dfroot:boot");
            wl.acquire();
            new Thread(() -> {
                try {
                    int rc = ExploitRunner.run(deCtx, this);
                    Log.i(TAG, "boot: exploit rc=" + rc);
                } catch (Exception e) {
                    Log.e(TAG, "boot: exploit exception", e);
                } finally {
                    wl.release();
                }
            }, "dfroot-boot").start();
        }
    }
}
