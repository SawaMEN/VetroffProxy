import com.vetroff.androidtun.Androidtun;
import com.vetroff.androidtun.Session;

/** Compile-only contract for external Android hosts. Never run as a VPN test. */
public final class TunApiSmoke {
    private TunApiSmoke() {}

    public static String inspectNeckoProfile(String link) throws Exception {
        return Androidtun.inspectNeckoProfile(link);
    }

    public static int decodeNeckoProfile(String link) throws Exception {
        com.vetroff.androidtun.NeckoProfile profile = Androidtun.decodeNeckoProfile(link);
        return profile.port();
    }

    public static String builtin(String link, int fd, int mtu, String dns4, String dns6)
            throws Exception {
        Session session = Androidtun.start(link, fd, mtu, dns4, dns6, false);
        try {
            return inspect(session);
        } finally {
            session.stop();
        }
    }

    public static String experimental(int port, String token, int fd, int mtu,
            String dns4, String dns6, int limit) throws Exception {
        Session session = Androidtun.startExperimentalNecko(
                port, token, fd, mtu, dns4, dns6, false, limit);
        try {
            return inspect(session);
        } finally {
            session.stop();
        }
    }

    private static String inspect(Session session) {
        return session.state() + ":" + session.running() + ":" +
                session.statusJSON() + ":" + session.lastError();
    }

    public static void onNetworkChanged(Session session) throws Exception {
        session.notifyNetworkChange();
    }

    public static String uninitialized() throws Exception {
        Session session = new Session();
        try {
            return inspect(session);
        } finally {
            session.stop();
        }
    }
}
