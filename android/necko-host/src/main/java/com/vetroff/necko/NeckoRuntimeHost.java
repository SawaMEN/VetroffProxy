package com.vetroff.necko;

import android.content.Context;
import android.app.Application;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import org.mozilla.gecko.GeckoThread;
import org.mozilla.gecko.EventDispatcher;
import org.mozilla.gecko.util.GeckoBundle;
import org.mozilla.geckoview.GeckoResult;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoRuntimeSettings;

/**
 * Experimental process-lifetime owner of the pinned GeckoView runtime.
 * It owns the experimental listener control, not Android VPN routing.
 * All methods are called on the Android main thread.
 */
public final class NeckoRuntimeHost {
    private static boolean claimed;
    private GeckoRuntime runtime;
    private Context applicationContext;
    private boolean transportClaimed;
    private volatile String transportCheckpoint = "not-dispatched";
    private boolean shutdownRequested;
    private final RuntimeLifecycle lifecycle = new RuntimeLifecycle();
    private final Handler lifecycleHandler = new Handler(Looper.getMainLooper());
    private static final long LIFECYCLE_POLL_MS = 250;

    // Observe transitional states even when the Activity is stopped or no
    // host code polls state(). No periodic work remains in stable states.
    private final Runnable lifecycleTick = new Runnable() {
        @Override public void run() {
            try {
                state();
            } catch (RuntimeException | LinkageError failure) {
                lifecycle.fail();
                requestFailureCleanup();
            }
            scheduleLifecycleTick();
        }
    };

    private void scheduleLifecycleTick() {
        lifecycleHandler.removeCallbacks(lifecycleTick);
        if (lifecycle.needsMonitoring()) {
            lifecycleHandler.postDelayed(lifecycleTick, LIFECYCLE_POLL_MS);
        }
    }

    private void requestFailureCleanup() {
        if (runtime != null && !shutdownRequested) {
            try {
                stop();
            } catch (IllegalStateException failure) {
                // stop() records failure. Never retry ambiguous shutdown.
            }
        }
    }

    private static void requireMainThread() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            throw new IllegalStateException("Gecko runtime requires the main thread");
        }
    }

    /**
     * Claim the process once, even if initialization fails. Gecko is not
     * restarted in the same process after shutdown.
     */
    public void start(Context context) {
        requireMainThread();
        if (claimed || !lifecycle.state().equals("idle")) {
            throw new IllegalStateException("Gecko runtime already claimed");
        }
        Context application = context.getApplicationContext();
        if (application == null) {
            throw new IllegalArgumentException("Application context required");
        }
        claimed = true;
        applicationContext = application;
        lifecycle.start(SystemClock.elapsedRealtime());
        try {
            GeckoRuntimeSettings settings = new GeckoRuntimeSettings.Builder()
                    .remoteDebuggingEnabled(false)
                    .consoleOutput(false)
                    .build();
            runtime = GeckoRuntime.create(application, settings);
            runtime.setDelegate(() -> {
                requireMainThread();
                runtime = null;
                lifecycle.shutdown();
                scheduleLifecycleTick();
            });
            scheduleLifecycleTick();
        } catch (RuntimeException | LinkageError failure) {
            lifecycle.fail();
            requestFailureCleanup();
            scheduleLifecycleTick();
            throw new IllegalStateException("Gecko runtime initialization failed");
        }
    }

    /** Native JNI and frontend readiness, not readiness to relay VPN traffic. */
    public String state() {
        requireMainThread();
        if (lifecycle.state().equals("idle")) {
            return "idle";
        }
        lifecycle.observe(GeckoThread.isState(GeckoThread.State.RUNNING),
                GeckoThread.isState(GeckoThread.State.CORRUPT_APK)
                        || GeckoThread.isState(GeckoThread.State.EXITED)
                        || GeckoThread.isState(GeckoThread.State.EXITING)
                        || GeckoThread.isState(GeckoThread.State.RESTARTING),
                SystemClock.elapsedRealtime());
        // A polled startup timeout or terminal native failure must not
        // leave a live runtime awaiting another manual stop request.
        if (lifecycle.state().equals("failed")) {
            requestFailureCleanup();
        }
        if (!lifecycle.needsMonitoring()) {
            lifecycleHandler.removeCallbacks(lifecycleTick);
        }
        return lifecycle.state();
    }

    /** No new runtime or tunnel may be created after this request. */
    public void stop() {
        requireMainThread();
        if (runtime == null || shutdownRequested
                || !lifecycle.requestStop(SystemClock.elapsedRealtime())) {
            return;
        }
        shutdownRequested = true;
        try {
            runtime.shutdown();
        } catch (RuntimeException | LinkageError failure) {
            lifecycle.fail();
            throw new IllegalStateException("Gecko runtime shutdown failed");
        } finally {
            scheduleLifecycleTick();
        }
    }

    /**
     * Create a loopback-only device diagnostic once Gecko is ready.
     * The diagnostic runs on a worker, outside an active VPN.
     */
    public NeckoLoopbackSmoke newLoopbackSmoke() {
        requireMainThread();
        if (!state().equals("runtime-ready") || runtime == null) {
            throw new IllegalStateException("Gecko runtime not ready");
        }
        return new NeckoLoopbackSmoke(runtime);
    }

    /** Create a finite local streaming diagnostic on the main thread. */
    public NeckoStreamSmoke newStreamSmoke() {
        requireMainThread();
        if (!state().equals("runtime-ready") || runtime == null) {
            throw new IllegalStateException("Gecko runtime not ready");
        }
        return new NeckoStreamSmoke(runtime);
    }

    /**
     * Read-only query of the experimental module in the native Gecko process.
     * Requires the new module-enabled AAR; the legacy diagnostic AAR does not
     * implement this event. Await the result with a bounded worker timeout.
     */
    public GeckoResult<GeckoBundle> queryModuleInfo() {
        requireMainThread();
        if (!state().equals("runtime-ready") || runtime == null) {
            throw new IllegalStateException("Gecko runtime not ready");
        }
        return EventDispatcher.getInstance().queryBundle("Vetroff:ModuleInfo");
    }

    /**
     * Experimental listener start before VPN integration. Host must declare
     * ACCESS_NETWORK_STATE and run in its private :vetroff_necko process.
     * A successful query proves listener creation only. Caller must await
     * with a bounded timeout and stop the process on ambiguous completion.
     */
    public GeckoResult<GeckoBundle> startTransport(NeckoTransportConfig config) {
        requireMainThread();
        transportCheckpoint = "checking-host";
        if (config == null || transportClaimed || !state().equals("runtime-ready")
                || runtime == null || Build.VERSION.SDK_INT < 28
                || !Application.getProcessName().equals(
                        applicationContext.getPackageName() + ":vetroff_necko")) {
            transportCheckpoint = "host-rejected";
            throw new IllegalStateException("Dedicated experimental runtime required");
        }
        ConnectivityManager manager = applicationContext.getSystemService(ConnectivityManager.class);
        Network active = manager == null ? null : manager.getActiveNetwork();
        NetworkCapabilities capabilities = active == null ? null
                : manager.getNetworkCapabilities(active);
        if (capabilities == null || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            transportCheckpoint = "network-rejected";
            throw new IllegalStateException("Non-VPN network required");
        }
        transportClaimed = true;
        if (config.transportSchema() == 2) {
            // The patched NSS API is gated by this existing dedicated-helper
            // marker. Only set it after checking the private process, runtime,
            // and non-VPN network. Never set it for a browser/UI process or
            // from untrusted profile input. Native registration still rejects
            // late/conflicting policy changes and verifies PKI plus any pin.
            transportCheckpoint = "identity-marker-setting";
            try {
                String root = applicationContext.getFilesDir().getAbsolutePath();
                Os.setenv("VETROFF_FIREVETROFF_ROOT", root, true);
                if (!root.equals(Os.getenv("VETROFF_FIREVETROFF_ROOT"))) {
                    throw new IllegalStateException("Native identity marker unavailable");
                }
            } catch (ErrnoException | RuntimeException failure) {
                transportCheckpoint = "identity-marker-failed";
                throw new IllegalStateException("Native identity marker unavailable");
            }
            transportCheckpoint = "identity-marker-set";
        }
        GeckoResult<GeckoBundle> result = EventDispatcher.getInstance().queryBundle(
                "Vetroff:TransportStart", config.toBundle());
        transportCheckpoint = "native-start-dispatched";
        return result;
    }

    /** Fixed process-local diagnostic label; never includes input or errors. */
    public String transportCheckpoint() {
        return transportCheckpoint;
    }

    /** Stop the experimental listener. Runtime restart requires a new process. */
    public GeckoResult<GeckoBundle> stopTransport() {
        requireMainThread();
        transportCheckpoint = "checking-stop";
        if (!transportClaimed || runtime == null || !state().equals("runtime-ready")) {
            transportCheckpoint = "stop-host-rejected";
            throw new IllegalStateException("Transport not started");
        }
        GeckoResult<GeckoBundle> result = EventDispatcher.getInstance().queryBundle("Vetroff:TransportStop");
        transportCheckpoint = "native-stop-dispatched";
        return result;
    }

    /** Native delegate confirmation, independent of the retained failure state. */
    public boolean shutdownConfirmed() {
        requireMainThread();
        return runtime == null && lifecycle.shutdownConfirmed();
    }

    /** Explicitly unavailable until the native transport and VPN gates pass. */
    public boolean vpnTransportAvailable() {
        return false;
    }
}
