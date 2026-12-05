package com.vetroff.necko.integration;

import android.content.Context;
import com.vetroff.androidhost.AndroidSessionController;
import com.vetroff.androidhost.SessionController;
import com.vetroff.androidtun.Androidtun;
import com.vetroff.necko.NeckoListenerWorker;
import com.vetroff.necko.NeckoRuntimeHost;
import com.vetroff.necko.NeckoRuntimeWorker;
import com.vetroff.necko.NeckoTransportConfig;
import com.vetroff.necko.NeckoTcpProbe;
import java.util.Objects;

/**
 * Experimental one-shot composition of the already separate runtime, listener
 * and TUN ownership adapters. The application remains responsible for user
 * consent, the descriptor factory, routing and process disposal on ambiguity.
 * No VPN capability is enabled or claimed by this class.
 */
public final class ExperimentalNeckoSession {
    private final AndroidSessionController controller;

    public ExperimentalNeckoSession(Context context, NeckoTransportConfig config,
            AndroidSessionController.DescriptorFactory descriptorFactory,
            int mtu, String dns4, String dns6, boolean tcpOnly) {
        this(context, config, descriptorFactory, mtu, dns4, dns6, tcpOnly,
                (stage, phase) -> {});
    }

    public ExperimentalNeckoSession(Context context, NeckoTransportConfig config,
            AndroidSessionController.DescriptorFactory descriptorFactory,
            int mtu, String dns4, String dns6, boolean tcpOnly,
            SessionController.StageObserver observer) {
        this(context, config, descriptorFactory, mtu, dns4, dns6, tcpOnly, observer, null);
    }

    /** Optional verified HTTPS gate before any descriptor is acquired. */
    public ExperimentalNeckoSession(Context context, NeckoTransportConfig config,
            AndroidSessionController.DescriptorFactory descriptorFactory,
            int mtu, String dns4, String dns6, boolean tcpOnly,
            SessionController.StageObserver observer, String httpsProbeTarget) {
        Objects.requireNonNull(config, "Transport configuration required");
        Objects.requireNonNull(observer, "Observer required");
        if (httpsProbeTarget != null && (config.transportSchema() != 2
                || !NeckoTcpProbe.validTarget(httpsProbeTarget))) {
            throw new IllegalArgumentException("Invalid verified HTTPS probe configuration");
        }
        Objects.requireNonNull(descriptorFactory, "Descriptor factory required");
        if (mtu < 1280 || mtu > 9000) {
            throw new IllegalArgumentException("Invalid TUN MTU");
        }

        NeckoRuntimeHost host = new NeckoRuntimeHost();
        NeckoRuntimeWorker runtime = new NeckoRuntimeWorker(host, context);
        NeckoListenerWorker listener = new NeckoListenerWorker(host,
                label -> observer.checkpoint("listener-detail", label));
        SessionController.Stage runtimeStage = new SessionController.Stage() {
            @Override public void start() throws Exception { runtime.start(); }
            @Override public void stop() throws Exception { runtime.stop(); }
        };
        SessionController.Stage listenerStage = new SessionController.Stage() {
            @Override public void start() throws Exception {
                listener.start(config);
                if (httpsProbeTarget != null) {
                    reportProbe(observer, "starting");
                    String result = NeckoTcpProbe.runHttps(
                            listener.port(), config.ipcToken(), httpsProbeTarget);
                    reportProbe(observer, result);
                    if (!"tcp-https-ok".equals(result)) {
                        throw new IllegalStateException("Remote HTTPS probe failed");
                    }
                }
            }
            @Override public void stop() throws Exception { listener.stop(); }
        };
        controller = new AndroidSessionController(runtimeStage, listenerStage,
                descriptorFactory, fd -> Androidtun.startExperimentalNecko(
                        listener.port(), config.ipcToken(), fd, mtu, dns4, dns6,
                        tcpOnly, config.maxConnections()), observer);
    }

    private static void reportProbe(SessionController.StageObserver observer, String result) {
        try {
            observer.checkpoint("remote-probe", result);
        } catch (RuntimeException | LinkageError ignored) {
            // Diagnostics do not own resources or change the probe result.
        }
    }

    /** Worker-only initialization. Remote HTTPS is checked only if explicitly configured. */
    public String start() {
        return controller.start();
    }

    /** Nonblocking request; the host must still invoke stop on its worker. */
    public void requestStop() {
        controller.requestStop();
    }

    /** Worker-only reverse cleanup. Do not retry an ambiguous native shutdown. */
    public String stop() {
        return controller.stop();
    }

    /** Local ownership status, not a network-health measurement. */
    public String state() {
        return controller.state();
    }

    public boolean nativeRunning() {
        return controller.nativeRunning();
    }

    public String trafficJSON() {
        return controller.trafficJSON();
    }

    public boolean vpnTransportAvailable() {
        return false;
    }
}
