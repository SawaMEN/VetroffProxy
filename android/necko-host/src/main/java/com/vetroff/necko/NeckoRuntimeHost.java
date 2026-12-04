package com.vetroff.necko;

import android.content.Context;
import android.os.Looper;
import org.mozilla.gecko.GeckoThread;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoRuntimeSettings;

/**
 * Experimental process-lifetime owner of the pinned GeckoView runtime.
 * It does not expose a tunnel, SOCKS listener, or VPN socket routing.
 * All methods are called on the Android main thread.
 */
public final class NeckoRuntimeHost {
    private static boolean claimed;
    private GeckoRuntime runtime;
    private String state = "idle";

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
        if (claimed || !state.equals("idle")) {
            throw new IllegalStateException("Gecko runtime already claimed");
        }
        Context application = context.getApplicationContext();
        if (application == null) {
            throw new IllegalArgumentException("Application context required");
        }
        claimed = true;
        state = "starting";
        try {
            GeckoRuntimeSettings settings = new GeckoRuntimeSettings.Builder()
                    .remoteDebuggingEnabled(false)
                    .consoleOutput(false)
                    .build();
            runtime = GeckoRuntime.create(application, settings);
            runtime.setDelegate(() -> {
                requireMainThread();
                runtime = null;
                state = state.equals("stopping") ? "stopped" : "failed";
            });
        } catch (RuntimeException | LinkageError failure) {
            state = "failed";
            if (runtime != null) {
                try {
                    runtime.shutdown();
                } catch (RuntimeException | LinkageError ignored) {
                    // The process remains claimed; no recovery by reloading Gecko.
                }
            }
            throw new IllegalStateException("Gecko runtime initialization failed");
        }
    }

    /** Native JNI and frontend readiness, not readiness to relay VPN traffic. */
    public String state() {
        requireMainThread();
        if (state.equals("starting")) {
            if (GeckoThread.isState(GeckoThread.State.RUNNING)) {
                state = "runtime-ready";
            } else if (GeckoThread.isState(GeckoThread.State.CORRUPT_APK)
                    || GeckoThread.isState(GeckoThread.State.EXITED)
                    || GeckoThread.isState(GeckoThread.State.EXITING)
                    || GeckoThread.isState(GeckoThread.State.RESTARTING)) {
                state = "failed";
            }
        }
        if (state.equals("runtime-ready")
                && !GeckoThread.isState(GeckoThread.State.RUNNING)) {
            state = "failed";
        }
        return state;
    }

    /** No new runtime or tunnel may be created after this request. */
    public void stop() {
        requireMainThread();
        if (runtime == null || state.equals("stopping") || state.equals("stopped")) {
            return;
        }
        state = "stopping";
        try {
            runtime.shutdown();
        } catch (RuntimeException | LinkageError failure) {
            state = "failed";
            throw new IllegalStateException("Gecko runtime shutdown failed");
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

    /** Explicitly unavailable until the native transport and VPN gates pass. */
    public boolean vpnTransportAvailable() {
        return false;
    }
}
