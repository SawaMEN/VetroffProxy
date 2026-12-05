import com.vetroff.androidhost.AndroidSessionController;
import com.vetroff.androidhost.SessionController;
import com.vetroff.androidtun.Androidtun;

/** Compile-only consumer of the generated AAR and host JAR. */
public final class AndroidSessionApiSmoke {
    private AndroidSessionApiSmoke() {}

    public static AndroidSessionController create(SessionController.Stage runtime,
            SessionController.Stage listener,
            AndroidSessionController.DescriptorFactory descriptor,
            String link, int mtu, String dns4, String dns6) {
        return new AndroidSessionController(runtime, listener, descriptor,
                fd -> Androidtun.start(link, fd, mtu, dns4, dns6, false));
    }

    public static String workerLifecycle(AndroidSessionController controller) {
        try {
            return controller.start();
        } finally {
            controller.stop();
        }
    }

    public static void cancel(AndroidSessionController controller) {
        controller.requestStop();
    }
}
