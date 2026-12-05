package com.vetroff.necko;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.Objects;
import java.util.function.Consumer;
import org.mozilla.gecko.util.GeckoBundle;
import org.mozilla.geckoview.GeckoResult;

/**
 * Worker-side, one-shot listener control. The caller owns the runtime and
 * must shut it down if a listener operation cannot be confirmed.
 * Listener readiness is not remote health or VPN qualification.
 */
public final class NeckoListenerWorker {
    private static final long DISPATCH_TIMEOUT_MS = 5000;
    private static final long START_TIMEOUT_MS = 20000;
    private static final long STOP_TIMEOUT_MS = 10000;
    private final NeckoRuntimeHost host;
    private final BoundedDispatch dispatch;
    private final ListenerLifecycle lifecycle = new ListenerLifecycle();
    private final Consumer<String> diagnostics;

    public NeckoListenerWorker(NeckoRuntimeHost host) {
        this(host, label -> {});
    }

    public NeckoListenerWorker(NeckoRuntimeHost host, Consumer<String> diagnostics) {
        this.host = Objects.requireNonNull(host);
        this.diagnostics = Objects.requireNonNull(diagnostics);
        Handler handler = new Handler(Looper.getMainLooper());
        dispatch = new BoundedDispatch(handler::post);
    }

    private void report(String label) {
        try {
            diagnostics.accept(label);
        } catch (RuntimeException | LinkageError ignored) {
            // Diagnostics must not change resource ownership.
        }
    }

    private static void requireWorker() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Listener operation requires a worker");
        }
    }

    private static long remaining(long deadline) {
        long left = deadline - SystemClock.elapsedRealtime();
        if (left <= 0) {
            throw new IllegalStateException("Listener deadline exceeded");
        }
        return left;
    }

    /** Start once and validate the native reply. No retry on failure. */
    public void start(NeckoTransportConfig config) throws Exception {
        requireWorker();
        startOnWorker(config);
    }

    private synchronized void startOnWorker(NeckoTransportConfig config) throws Exception {
        Objects.requireNonNull(config);
        lifecycle.begin();
        boolean success = false;
        String phase = "start-dispatch";
        try {
            long deadline = SystemClock.elapsedRealtime() + START_TIMEOUT_MS;
            if (config.transportSchema() == 2) {
                phase = "module-info";
                GeckoResult<GeckoBundle> query = dispatch.call(host::queryModuleInfo,
                        Math.min(DISPATCH_TIMEOUT_MS, remaining(deadline)));
                GeckoBundle info = query.poll(remaining(deadline));
                if (info == null || info.getInt("schema", -1) != 1
                        || !"VetroffRuntime".equals(info.getString("module"))
                        || info.getInt("transportSchema", -1) != 2
                        || info.getBoolean("vpnTransportAvailable", true)) {
                    throw new IllegalStateException("Identity bridge not confirmed");
                }
                report("module-schema2-confirmed");
            }
            phase = "start-dispatch";
            GeckoResult<GeckoBundle> pending = dispatch.call(
                    () -> host.startTransport(config),
                    Math.min(DISPATCH_TIMEOUT_MS, remaining(deadline)));
            report(host.transportCheckpoint());
            phase = "native-start-reply";
            GeckoBundle reply = pending.poll(remaining(deadline));
            if (reply == null) throw new IllegalStateException("Missing listener reply");
            phase = "start-ack-validation";
            lifecycle.ready(config.transportSchema(), reply.getInt("schema", -1),
                    reply.getString("state"), reply.getInt("port", 0),
                    reply.getBoolean("vpnTransportAvailable", true),
                    reply.getBoolean("identityPolicyConfigured", false));
            success = true;
        } catch (InterruptedException failure) {
            report("start-interrupted");
            throw failure;
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            report(host.transportCheckpoint());
            report(phase + "-failed");
            throw new IllegalStateException("Listener startup unconfirmed");
        } finally {
            if (!success) lifecycle.fail();
        }
    }

    /** Local listener port; valid only after successful start. */
    public synchronized int port() {
        return lifecycle.port();
    }

    public synchronized String state() {
        return lifecycle.state();
    }

    /** Confirm exact native stop response, or report terminal ambiguity. */
    public void stop() throws Exception {
        requireWorker();
        stopOnWorker();
    }

    private synchronized void stopOnWorker() throws Exception {
        if (!lifecycle.beginStop()) return;
        boolean success = false;
        String phase = "stop-dispatch";
        try {
            long deadline = SystemClock.elapsedRealtime() + STOP_TIMEOUT_MS;
            GeckoResult<GeckoBundle> pending = dispatch.call(host::stopTransport,
                    Math.min(DISPATCH_TIMEOUT_MS, remaining(deadline)));
            report(host.transportCheckpoint());
            phase = "native-stop-reply";
            GeckoBundle reply = pending.poll(remaining(deadline));
            if (reply == null) throw new IllegalStateException("Missing listener reply");
            phase = "stop-ack-validation";
            lifecycle.stopped(reply.getInt("schema", -1), reply.getString("state"));
            success = true;
        } catch (InterruptedException failure) {
            throw failure;
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            report(host.transportCheckpoint());
            report(phase + "-failed");
            throw new IllegalStateException("Listener shutdown unconfirmed");
        } finally {
            if (!success) lifecycle.fail();
        }
    }
}
