package io.shafthq.rogterm.android;

import android.app.Notification;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import java.lang.ref.WeakReference;

/**
 * Scoped {@code dataSync} Foreground Service keeping the quiet SPKI-pinned mTLS 1.3 watch socket
 * alive while watching active Chaos Pocket Terminal tasks in the background, with mandatory 5-second immediate
 * {@link #startForeground} promotion, pending-token tracking, and API 34 + API 35 {@code onTimeout}
 * guards.
 */
public final class TerminalWatchService extends Service {

    private static volatile WeakReference<TerminalWatchService> liveInstanceRef =
            new WeakReference<>(null);

    static TerminalWatchService peekLiveInstance() {
        return liveInstanceRef.get();
    }

    private static void clearLiveInstanceIfMatches(TerminalWatchService expected) {
        TerminalWatchService cur = liveInstanceRef.get();
        if (cur == expected) {
            liveInstanceRef = new WeakReference<>(null);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        // ADV1-AND-01: Never publish liveInstanceRef before startForeground() succeeds in
        // onStartCommand(), preventing premature stopSelf() during the onCreate..onStartCommand gap.
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        TerminalWatchController controller = TerminalWatchController.getInstance(this);
        String action = (intent != null) ? intent.getAction() : null;

        if (TerminalWatchController.ACTION_STOP_WATCHING.equals(action)
                && controller.pendingFgsStartCount() == 0
                && peekLiveInstance() == null) {
            controller.onUserStoppedWatchingFromShade();
            stopSelf(startId);
            return Service.START_NOT_STICKY;
        }

        Notification statusNotif = controller.buildWatchStatusNotification();
        try {
            // Mandatory unconditional promotion satisfying Android 12-15 5s FGS contract
            startForeground(
                    TerminalWatchController.NOTIF_ID_WATCH_STATUS,
                    statusNotif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } catch (RuntimeException ex) {
            clearLiveInstanceIfMatches(this);
            controller.onFgsPromotionDeniedOnLooper();
            stopSelf(startId);
            return Service.START_NOT_STICKY;
        }

        liveInstanceRef = new WeakReference<>(this);
        int remainingPending = controller.onFgsPromotedOnLooper();

        if (TerminalWatchController.ACTION_STOP_WATCHING.equals(action)) {
            controller.onUserStoppedWatchingFromShade();
            if (remainingPending == 0) {
                stopForegroundAndSelfImmediate();
            }
            return Service.START_NOT_STICKY;
        }

        if (!controller.isBackgroundWatchActive() && remainingPending == 0) {
            stopForegroundAndSelfImmediate();
            return Service.START_NOT_STICKY;
        }

        return Service.START_NOT_STICKY;
    }

    void stopForegroundAndSelfImmediate() {
        clearLiveInstanceIfMatches(this);
        try {
            stopForeground(Service.STOP_FOREGROUND_REMOVE);
        } catch (RuntimeException ignored) {
        }
        try {
            stopSelf();
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void onTimeout(int startId) {
        handleOsForegroundTimeout(startId);
    }

    @Override
    public void onTimeout(int startId, int fgsType) {
        handleOsForegroundTimeout(startId);
    }

    private void handleOsForegroundTimeout(int startId) {
        clearLiveInstanceIfMatches(this);
        try {
            TerminalWatchController.getInstance(this).onWatchServiceTimedOutByOs();
        } catch (RuntimeException ignored) {
        }
        try {
            stopForeground(Service.STOP_FOREGROUND_REMOVE);
        } catch (RuntimeException ignored) {
        }
        try {
            stopSelf(startId);
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void onDestroy() {
        clearLiveInstanceIfMatches(this);
        super.onDestroy();
    }
}
