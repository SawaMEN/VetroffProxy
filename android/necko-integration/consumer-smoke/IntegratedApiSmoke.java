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

    public static String lifecycle(ExperimentalNeckoSession session) {
        try {
            return session.start() + ":" + session.state() + ":" + session.vpnTransportAvailable();
        } finally {
            session.stop();
        }
    }

    public static void cancel(ExperimentalNeckoSession session) {
        session.requestStop();
    }
}
