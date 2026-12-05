package com.vetroff.necko;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.Objects;

/**
 * One-shot worker adapter for Gecko runtime ownership. Does not start a
 * listener, establish a VPN, or change network routing.
 */
public final class NeckoRuntimeWorker {
    private static final long DISPATCH_TIMEOUT_MS = 5000;
    private static final long START_TIMEOUT_MS = 35000;
    private static final long STOP_TIMEOUT_MS = 15000;
    private static final long OBSERVE_INTERVAL_MS = 100;
    private final NeckoRuntimeHost host;
    private final BoundedDispatch dispatch;
    private Context context;
    private boolean attempted;
    private boolean stopAttempted;
    private boolean stopped;

    public NeckoRuntimeWorker(NeckoRuntimeHost host, Context context) {
        this.host = Objects.requireNonNull(host);
        this.context = Objects.requireNonNull(
                Objects.requireNonNull(context).getApplicationContext());
        Handler handler = new Handler(Looper.getMainLooper());
        this.dispatch = new BoundedDispatch(handler::post);
    }

    private static void requireWorker() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Runtime operation requires a worker");
        }
    }

    private static long remaining(long deadline) {
        long left = deadline - SystemClock.elapsedRealtime();
        if (left <= 0) {
            throw new IllegalStateException("Runtime lifecycle deadline exceeded");
        }
        return Math.min(left, DISPATCH_TIMEOUT_MS);
    }

    /** Local runtime readiness only. A failed start must be followed by stop. */
    public synchronized void start() throws Exception {
        requireWorker();
        if (attempted || stopAttempted) {
            throw new IllegalStateException("Runtime worker already used");
        }
        attempted = true;
        Context application = context;
        context = null;
        long deadline = SystemClock.elapsedRealtime() + START_TIMEOUT_MS;
        dispatch.call(() -> {
            host.start(application);
            return null;
        }, remaining(deadline));
        while (true) {
            String state = dispatch.call(host::state, remaining(deadline));
            if ("runtime-ready".equals(state)) return;
            if (!"starting".equals(state)) {
                throw new IllegalStateException("Runtime startup failed");
            }
            Thread.sleep(Math.min(OBSERVE_INTERVAL_MS, remaining(deadline)));
        }
    }

    /**
     * Confirm the native shutdown callback, not merely a failed lifecycle
     * label. On ambiguity the dedicated process must be discarded by its
     * owner. A timed-out operation is not retried.
     */
    public synchronized void stop() throws Exception {
        requireWorker();
        if (stopped) return;
        if (stopAttempted) {
            throw new IllegalStateException("Runtime shutdown unconfirmed");
        }
        stopAttempted = true;
        context = null;
        if (!attempted) {
            stopped = true;
            return;
        }
        long deadline = SystemClock.elapsedRealtime() + STOP_TIMEOUT_MS;
        dispatch.call(() -> {
            host.stop();
            return null;
        }, remaining(deadline));
        while (true) {
            boolean confirmed = dispatch.call(host::shutdownConfirmed, remaining(deadline));
            if (confirmed) {
                stopped = true;
                return;
            }
            Thread.sleep(Math.min(OBSERVE_INTERVAL_MS, remaining(deadline)));
        }
    }
}
