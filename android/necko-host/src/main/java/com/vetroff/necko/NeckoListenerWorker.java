package com.vetroff.necko;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.Objects;
import java.util.function.Consumer;
import org.mozilla.gecko.util.GeckoBundle;
import org.mozilla.geckoview.GeckoResult;

/**
 * Android adapter for one-shot listener control. The caller owns the runtime
 * and must shut it down if a listener operation cannot be confirmed.
 */
public final class NeckoListenerWorker {
    private final ListenerWorkerControl<NeckoTransportConfig> control;

    public NeckoListenerWorker(NeckoRuntimeHost host) {
        this(host, label -> {});
    }

    public NeckoListenerWorker(NeckoRuntimeHost host, Consumer<String> diagnostics) {
        Objects.requireNonNull(host);
        Objects.requireNonNull(diagnostics);
        Handler handler = new Handler(Looper.getMainLooper());
        control = new ListenerWorkerControl<>(
                new ListenerWorkerControl.Owner<NeckoTransportConfig>() {
                    @Override public ListenerWorkerControl.Pending<Boolean> queryIdentityBridge() {
                        GeckoResult<GeckoBundle> pending = host.queryModuleInfo();
                        return timeout -> {
                            GeckoBundle info = pending.poll(timeout);
                            return info != null && info.getInt("schema", -1) == 1
                                    && "VetroffRuntime".equals(info.getString("module"))
                                    && info.getInt("transportSchema", -1) == 2
                                    && !info.getBoolean("vpnTransportAvailable", true);
                        };
                    }

                    @Override public ListenerWorkerControl.Pending<ListenerWorkerControl.StartReply>
                            start(NeckoTransportConfig config) {
                        GeckoResult<GeckoBundle> pending = host.startTransport(config);
                        return timeout -> {
                            GeckoBundle reply = pending.poll(timeout);
                            return reply == null ? null : new ListenerWorkerControl.StartReply(
                                    reply.getInt("schema", -1), reply.getString("state"),
                                    reply.getInt("port", 0),
                                    reply.getBoolean("vpnTransportAvailable", true),
                                    reply.getBoolean("identityPolicyConfigured", false));
                        };
                    }

                    @Override public ListenerWorkerControl.Pending<ListenerWorkerControl.StopReply>
                            stop() {
                        GeckoResult<GeckoBundle> pending = host.stopTransport();
                        return timeout -> {
                            GeckoBundle reply = pending.poll(timeout);
                            return reply == null ? null : new ListenerWorkerControl.StopReply(
                                    reply.getInt("schema", -1), reply.getString("state"));
                        };
                    }

                    @Override public String checkpoint() { return host.transportCheckpoint(); }
                }, new BoundedDispatch(handler::post), SystemClock::elapsedRealtime, diagnostics);
    }

    private static void requireWorker() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Listener operation requires a worker");
        }
    }

    /** Start once and validate the native reply. No retry on failure. */
    public void start(NeckoTransportConfig config) throws Exception {
        requireWorker();
        startOnWorker(config);
    }

    private synchronized void startOnWorker(NeckoTransportConfig config) throws Exception {
        Objects.requireNonNull(config);
        control.start(config, config.transportSchema());
    }

    /** Local listener port; valid only after successful start. */
    public synchronized int port() { return control.port(); }

    public synchronized String state() { return control.state(); }

    /** Confirm exact native stop response, or report terminal ambiguity. */
    public void stop() throws Exception {
        requireWorker();
        stopOnWorker();
    }

    private synchronized void stopOnWorker() throws Exception {
        control.stop();
    }
}
