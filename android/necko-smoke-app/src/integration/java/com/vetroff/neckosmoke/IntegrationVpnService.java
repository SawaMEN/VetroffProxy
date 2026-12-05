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
    private final VpnRunGuard guard = new VpnRunGuard();
    private final CountDownLatch wake = new CountDownLatch(1);
    private final Object reportLock = new Object();
    private volatile ExperimentalNeckoSession session;
    private String report = "Integration 0.17";
    private static volatile String trafficDisplay = "No traffic snapshot";
    private long began;
    private boolean started;

    private static final class Request {
        final NeckoTransportConfig config;
        final String target;
        final int minutes;
        final boolean ipv6;
        final boolean ipv6Dns;
        final long expires = SystemClock.elapsedRealtime() + 30000;
        Request(NeckoTransportConfig config, String target, int minutes, boolean ipv6, boolean ipv6Dns) {
            this.config = config;
            this.target = target;
            this.minutes = minutes;
            this.ipv6 = ipv6;
            this.ipv6Dns = ipv6Dns;
        }
    }

    static void launch(Context context, NeckoTransportConfig config, String target, int minutes,
            boolean ipv6, boolean ipv6Dns) {
        if (Looper.myLooper() != Looper.getMainLooper() || Build.VERSION.SDK_INT < 29
                || !Application.getProcessName().equals(context.getPackageName() + ":vetroff_necko")
                || VpnService.prepare(context) != null || config == null || config.transportSchema() != 2
                || (ipv6Dns && !ipv6) || !NeckoTcpProbe.validTarget(target) || minutes < 1 || minutes > 60 || claimed || pending != null) {
            throw new IllegalStateException("Explicit experimental VPN consent required");
        }
        pending = new Request(config, target, minutes, ipv6, ipv6Dns);
        trafficDisplay = "No traffic snapshot";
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

    static String trafficDisplay() { return trafficDisplay; }

    static String currentStatus() {
        IntegrationVpnService service = active;
        return service == null ? status : service.guard.state();
    }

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
        checkpoint("connection-limit:" + request.config.maxConnections());
        checkpoint(request.ipv6 ? "route-mode:dual-stack" : "route-mode:ipv4-only");
        checkpoint(request.ipv6Dns ? "dns-mode:dual-stack" : "dns-mode:ipv4-only");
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

    private boolean stillAuthorized() {
        try {
            return VpnService.prepare(this) == null && !isAlwaysOn() && !isLockdownEnabled();
        } catch (RuntimeException failure) {
            return false;
        }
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
            if (guard.stopping() || !sameNetwork(manager, baseline)) {
                checkpoint("vpn:initial-network-unavailable");
                return;
            }
            ExperimentalVpnDescriptorFactory factory = new ExperimentalVpnDescriptorFactory(
                    this, 1500, InetAddress.getByName(DNS4),
                    request.ipv6Dns ? InetAddress.getByName(DNS6) : null, request.ipv6,
                    () -> guard.stopping() || !stillAuthorized() || !sameNetwork(manager, baseline));
            owned = new ExperimentalNeckoSession(getApplicationContext(), request.config,
                    factory, 1500, DNS4, request.ipv6Dns ? DNS6 : "", false,
                    (stage, phase) -> checkpoint(stage + ":" + phase), request.target);
            session = owned;
            if (guard.stopping()) owned.requestStop();
            String startedState = owned.start();
            checkpoint("start-result:" + startedState);
            if (!"running".equals(startedState) || !guard.markRunning()) return;
            checkpoint("vpn:running");
            MAIN.post(() -> {
                if (active == this && !guard.stopping()) {
                    try {
                        NotificationManager notifications = getSystemService(NotificationManager.class);
                        if (notifications != null) notifications.notify(NOTICE,
                                notification("Connected for up to " + request.minutes + " minutes; tap Disconnect to stop"));
                    } catch (RuntimeException failure) {
                        requestStop("notification-failed");
                    }
                }
            });
            long deadline = SystemClock.elapsedRealtime() + request.minutes * 60000L;
            while (!guard.stopping()) {
                sampleTraffic(owned, false);
                String reason = VpnRunGuard.requiredStop(stillAuthorized(),
                        sameNetwork(manager, baseline), owned.nativeRunning(),
                        SystemClock.elapsedRealtime(), deadline);
                if (reason != null) requestStop(reason);
                else wake.await(1000, TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            requestStop("interrupted");
        } catch (Exception | LinkageError failure) {
            checkpoint("vpn:worker-failed");
        } finally {
            if (owned != null) sampleTraffic(owned, true);
            checkpoint("vpn-stop-reason:" + guard.reason());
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

    /** Aggregate only; sample before native teardown. No remote names or addresses. */
    private void sampleTraffic(ExperimentalNeckoSession owned, boolean persist) {
        try {
            org.json.JSONObject stats = new org.json.JSONObject(owned.trafficJSON());
            StringBuilder output = new StringBuilder();
            for (String key : new String[]{"tcp4", "tcp6", "udp4", "udp6", "dns53"}) {
                org.json.JSONObject pair = stats.getJSONObject(key);
                long tx = pair.getLong("tx");
                long rx = pair.getLong("rx");
                if (tx < 0 || rx < 0) throw new IllegalStateException("Invalid traffic snapshot");
                output.append(key).append(":tx=").append(tx).append(",rx=").append(rx).append('\n');
            }
            trafficDisplay = output.toString().trim();
            String udp443 = "udp443:unavailable";
            try {
                org.json.JSONObject diag = stats.getJSONObject("udp443");
                StringBuilder details = new StringBuilder("udp443");
                for (String key : new String[]{"attempts", "rejected", "open_failed", "send_failed", "receive_ended", "tx", "rx"}) {
                    long value = diag.getLong(key);
                    if (value < 0) throw new IllegalStateException("Invalid UDP diagnostic");
                    details.append(':').append(key).append('=').append(value);
                }
                udp443 = details.toString();
            } catch (Exception ignored) {
                // Older native API remains readable; never invent zero counts.
            }
            String udpOpen = "udp443-open:unavailable";
            try {
                org.json.JSONObject diag = stats.getJSONObject("udp443_open");
                StringBuilder details = new StringBuilder("udp443-open");
                for (String key : new String[]{"opened", "capacity", "timeout", "rejected", "ipc_closed", "other"}) {
                    long value = diag.getLong(key);
                    if (value < 0) throw new IllegalStateException("Invalid UDP open diagnostic");
                    details.append(':').append(key).append('=').append(value);
                }
                udpOpen = details.toString();
            } catch (Exception ignored) {
                // Older native API remains readable.
            }
            String payload = trafficDisplay;
            trafficDisplay = payload + "\n" + udp443 + "\n" + udpOpen;
            if (persist) {
                // Publish the full snapshot in one atomic report write.
                checkpoint("traffic:" + payload.replace("\n", "\ntraffic:") + "\n" + udp443 + "\n" + udpOpen);
            }
        } catch (Exception | LinkageError failure) {
            if (persist) checkpoint("traffic:unavailable");
        }
    }

    private void checkpoint(String label) {
        synchronized (reportLock) {
            report += "\n" + label;
            if (report.length() > 4096) report = report.substring(report.length() - 4096);
            try {
                IntegrationReport.write(this, Process.myPid(), began, report);
            } catch (java.io.IOException ignored) {
                android.util.Log.w("VetroffVPN", "Checkpoint publication failed");
            }
        }
    }

    private void requestStop(String reason) {
        if (!guard.requestStop(reason)) return;
        ExperimentalNeckoSession owned = session;
        if (owned != null) owned.requestStop();
        wake.countDown();
    }

    private void finishService() {
        guard.finish();
        status = "stopped";
        if (active == this) active = null;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override public void onRevoke() {
        requestStop("permission-revoked");
    }

    @Override public void onDestroy() {
        // A destroyed service still owns its worker until cleanup finishes.
        requestStop("service-destroyed");
        super.onDestroy();
    }
}
