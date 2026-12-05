import android.content.Context;
import com.vetroff.androidhost.AndroidSessionController;
import com.vetroff.necko.NeckoTransportConfig;
import com.vetroff.necko.integration.ExperimentalNeckoSession;

/** Compile-only public API consumer; never executed as a VPN test. */
public final class IntegratedApiSmoke {
    private IntegratedApiSmoke() {}

    public static ExperimentalNeckoSession create(Context context, NeckoTransportConfig config,
            AndroidSessionController.DescriptorFactory factory, int mtu, String dns4, String dns6) {
        return new ExperimentalNeckoSession(context, config, factory, mtu, dns4, dns6, false);
    }

    public static ExperimentalNeckoSession createWithHttpsProbe(Context context,
            NeckoTransportConfig config, AndroidSessionController.DescriptorFactory factory,
            String target) {
        return new ExperimentalNeckoSession(context, config, factory, 1500, "", "", true,
                (stage, phase) -> {}, target);
    }

    public static String lifecycle(ExperimentalNeckoSession session) {
        try {
            return session.start() + ":" + session.state() + ":" + session.vpnTransportAvailable();
        } finally {
            session.stop();
        }
    }

    public static AndroidSessionController.DescriptorFactory descriptor(
            android.net.VpnService service, java.net.InetAddress dns4,
            java.net.InetAddress dns6, java.util.function.BooleanSupplier revoked) {
        return new com.vetroff.necko.integration.ExperimentalVpnDescriptorFactory(
                service, 1500, dns4, dns6, revoked);
    }

    public static NeckoTransportConfig decode(String link) {
        return com.vetroff.necko.integration.NeckoProfileImport.decode(link, 16);
    }

    public static void cancel(ExperimentalNeckoSession session) {
        session.requestStop();
    }
}
