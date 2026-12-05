package com.vetroff.neckosmoke;

import android.app.Application;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import com.vetroff.necko.NeckoTransportConfig;
import com.vetroff.necko.NeckoTcpProbe;
import com.vetroff.necko.integration.ExperimentalNeckoSession;
import com.vetroff.necko.integration.ExperimentalVpnDescriptorFactory;
import java.net.InetAddress;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** One-shot explicitly consented system VPN experiment. No persistent profile. */
public final class IntegrationVpnService extends VpnService {
    private static final String START = "com.vetroff.neckosmoke.START_VPN";
    private static final String STOP = "com.vetroff.neckosmoke.STOP_VPN";
    private static final String CHANNEL = "vetroff-vpn-experiment";
    private static final int NOTICE = 1701;
    private static final String DNS4 = "1.1.1.1";
    private static final String DNS6 = "2606:4700:4700::1111";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static Request pending;
    private static boolean claimed;
    private static volatile IntegrationVpnService active;
    private static volatile String status = "idle";
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final CountDownLatch wake = new CountDownLatch(1);
    private volatile ExperimentalNeckoSession session;
    private volatile String stopReason = "none";
    private String report = "Integration 0.11";
    private long began;
    private boolean started;

    private static final class Request {
        final NeckoTransportConfig config;
        final String target;
        final long expires = SystemClock.elapsedRealtime() + 30000;
        Request(NeckoTransportConfig config, String target) {
            this.config = config;
            this.target = target;
        }
    }

    static void launch(Context context, NeckoTransportConfig config, String target) {
        if (Looper.myLooper() != Looper.getMainLooper() || Build.VERSION.SDK_INT < 29
                || !Application.getProcessName().equals(context.getPackageName() + ":vetroff_necko")
                || VpnService.prepare(context) != null || config == null || config.transportSchema() != 2
                || !NeckoTcpProbe.validTarget(target) || claimed || pending != null) {
            throw new IllegalStateException("Explicit experimental VPN consent required");
        }
        pending = new Request(config, target);
        status = "starting";
        try {
            context.startForegroundService(new Intent(context, IntegrationVpnService.class).setAction(START));
            // No credentials in Intent extras, files or saved state.
            MAIN.postDelayed(() -> {
                if (pending != null && SystemClock.elapsedRealtime() >= pending.expires) {
                    pending = null;
                    status = "request-expired";
                }
            }, 30000);
        } catch (RuntimeException failure) {
            pending = null;
            status = "launch-failed";
            throw new IllegalStateException("Foreground VPN launch failed");
        }
    }

    static String currentStatus() { return status; }

    static void cancelFromActivity() {
        pending = null;
        IntegrationVpnService service = active;
        if (service != null) service.requestStop("user");
        else if ("starting".equals(status)) status = "cancelled";
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : intent.getAction();
        if (STOP.equals(action)) {
            requestStop("user");
            if (!started) stopSelf();
            return START_NOT_STICKY;
        }
        if (started) return START_NOT_STICKY;
        Request request = pending;
        pending = null;
        if (!START.equals(action) || claimed || request == null
                || SystemClock.elapsedRealtime() >= request.expires
                || Build.VERSION.SDK_INT < 29 || VpnService.prepare(this) != null
                || !Application.getProcessName().equals(getPackageName() + ":vetroff_necko")) {
            status = "request-rejected";
            stopSelf();
            return START_NOT_STICKY;
        }
        claimed = true;
        started = true;
        active = this;
        began = System.currentTimeMillis();
        checkpoint("probe-mode:system-vpn");
        checkpoint("transport-schema:2");
        try {
            startForeground(NOTICE, notification("Checking server before VPN startup"));
            if (isAlwaysOn() || isLockdownEnabled()) throw new IllegalStateException("Unsupported VPN mode");
            new Thread(() -> runSession(request), "vetroff-vpn-worker").start();
        } catch (RuntimeException | LinkageError failure) {
            checkpoint("vpn:foreground-or-start-failed");
            finishService();
        }
        return START_NOT_STICKY;
    }

    private Notification notification(String message) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager == null) throw new IllegalStateException("Notification service unavailable");
        manager.createNotificationChannel(new NotificationChannel(
                CHANNEL, "Experimental VPN", NotificationManager.IMPORTANCE_LOW));
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, IntegrationVpnService.class).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent open = PendingIntent.getActivity(this, 2,
                new Intent(this, IntegrationSmokeActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Vetroff experimental VPN")
                .setContentText(message)
                .setContentIntent(open)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        android.graphics.drawable.Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                        "Disconnect", stop).build())
                .build();
    }

    private boolean sameNetwork(ConnectivityManager manager, Network baseline) {
        try {
            if (manager == null || baseline == null || !baseline.equals(manager.getActiveNetwork())) return false;
            NetworkCapabilities caps = manager.getNetworkCapabilities(baseline);
            return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (RuntimeException failure) {
            return false;
        }
    }

    private void runSession(Request request) {
        ExperimentalNeckoSession owned = null;
        try {
            ConnectivityManager manager = getSystemService(ConnectivityManager.class);
            Network baseline = manager == null ? null : manager.getActiveNetwork();
            if (cancelled.get() || !sameNetwork(manager, baseline)) {
                checkpoint("vpn:initial-network-unavailable");
                return;
            }
            ExperimentalVpnDescriptorFactory factory = new ExperimentalVpnDescriptorFactory(
                    this, 1500, InetAddress.getByName(DNS4), InetAddress.getByName(DNS6),
                    () -> cancelled.get() || !sameNetwork(manager, baseline));
            owned = new ExperimentalNeckoSession(getApplicationContext(), request.config,
                    factory, 1500, DNS4, DNS6, false,
                    (stage, phase) -> checkpoint(stage + ":" + phase), request.target);
            session = owned;
            if (cancelled.get()) owned.requestStop();
            String startedState = owned.start();
            checkpoint("start-result:" + startedState);
            if (!"running".equals(startedState) || cancelled.get()) return;
            status = "running";
            checkpoint("vpn:running");
            MAIN.post(() -> {
                if (active == this && !cancelled.get()) {
                    try {
                        NotificationManager notifications = getSystemService(NotificationManager.class);
                        if (notifications != null) notifications.notify(NOTICE,
                                notification("Connected for up to 5 minutes; tap Disconnect to stop"));
                    } catch (RuntimeException failure) {
                        requestStop("notification-failed");
                    }
                }
            });
            long deadline = SystemClock.elapsedRealtime() + 300000L;
            while (!cancelled.get()) {
                if (!sameNetwork(manager, baseline)) requestStop("network-changed");
                else if (!owned.nativeRunning()) requestStop("native-engine-stopped");
                else if (SystemClock.elapsedRealtime() >= deadline) requestStop("test-time-limit");
                else wake.await(1000, TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            requestStop("interrupted");
        } catch (Exception | LinkageError failure) {
            checkpoint("vpn:worker-failed");
        } finally {
            checkpoint("vpn-stop-reason:" + stopReason);
            if (owned != null) {
                try {
                    checkpoint("stop-requested");
                    checkpoint("stop-result:" + owned.stop());
                } catch (RuntimeException | LinkageError failure) {
                    checkpoint("stop-result:cleanup-failed");
                }
            }
            session = null;
            MAIN.post(this::finishService);
        }
    }

    private synchronized void checkpoint(String label) {
        report += "\n" + label;
        if (report.length() > 4096) report = report.substring(report.length() - 4096);
        try {
            IntegrationReport.write(this, Process.myPid(), began, report);
        } catch (java.io.IOException ignored) {
            android.util.Log.w("VetroffVPN", "Checkpoint publication failed");
        }
    }

    private synchronized void requestStop(String reason) {
        if (!cancelled.compareAndSet(false, true)) return;
        stopReason = reason;
        status = "stopping";
        ExperimentalNeckoSession owned = session;
        if (owned != null) owned.requestStop();
        wake.countDown();
    }

    private void finishService() {
        status = "stopped";
        if (active == this) active = null;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public void onRevoke() {
        requestStop("permission-revoked");
    }

    @Override public void onDestroy() {
        if (!"stopped".equals(status)) requestStop("service-destroyed");
        if (active == this) active = null;
        super.onDestroy();
    }
}
