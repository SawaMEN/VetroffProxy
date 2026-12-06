package com.vetroff.necko;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.Objects;

/**
 * Android worker adapter for one-shot runtime ownership. Does not start a
 * listener, establish a VPN, or change network routing.
 */
public final class NeckoRuntimeWorker {
    private final RuntimeWorkerControl<Context> control;

    public NeckoRuntimeWorker(NeckoRuntimeHost host, Context context) {
        Objects.requireNonNull(host);
        Context application = Objects.requireNonNull(
                Objects.requireNonNull(context).getApplicationContext());
        Handler handler = new Handler(Looper.getMainLooper());
        control = new RuntimeWorkerControl<>(new RuntimeWorkerControl.Owner<Context>() {
            @Override public void start(Context value) { host.start(value); }
            @Override public String state() { return host.state(); }
            @Override public void stop() { host.stop(); }
            @Override public boolean shutdownConfirmed() { return host.shutdownConfirmed(); }
        }, application, new BoundedDispatch(handler::post),
                SystemClock::elapsedRealtime, Thread::sleep);
    }

    private static void requireWorker() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Runtime operation requires a worker");
        }
    }

    /** Local runtime readiness only. A failed start must be followed by stop. */
    public synchronized void start() throws Exception {
        requireWorker();
        control.start();
    }

    /**
     * Confirm the native shutdown callback, not merely a failed lifecycle
     * label. On ambiguity the dedicated process must be discarded by its
     * owner. A timed-out operation is not retried.
     */
    public synchronized void stop() throws Exception {
        requireWorker();
        control.stop();
    }
}
