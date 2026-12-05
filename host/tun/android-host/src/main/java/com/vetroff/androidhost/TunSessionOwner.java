package com.vetroff.androidhost;

import android.os.Looper;
import android.os.ParcelFileDescriptor;
import com.vetroff.androidtun.Session;
import java.util.Objects;

/**
 * Experimental ownership helper for an already-started Android TUN session.
 * The application establishes VPN consent/routing and starts both backends.
 * This class does not start a VPN or establish transport qualification.
 */
public final class TunSessionOwner {
    /** Must return only after the requested cleanup has been confirmed.
     * Implementations must be bounded and must not reenter this owner.
     * Gecko operations must dispatch to the Android main thread themselves.
     */
    public interface CleanupAction {
        void run() throws Exception;
    }

    private final SessionCleanup cleanup;

    /**
     * Transfer exclusive cleanup ownership of the session and original TUN
     * descriptor after successful startup. Do not separately close them.
     * The two callbacks belong to the same dedicated native runtime.
     */
    public TunSessionOwner(Session session, ParcelFileDescriptor descriptor,
            CleanupAction stopListener, CleanupAction stopRuntime) {
        Objects.requireNonNull(session, "Session required");
        Objects.requireNonNull(descriptor, "Descriptor required");
        Objects.requireNonNull(stopListener, "Listener cleanup required");
        Objects.requireNonNull(stopRuntime, "Runtime cleanup required");
        cleanup = new SessionCleanup(session::stop, descriptor::close,
                stopListener::run, stopRuntime::run);
    }

    /** Local ownership state only; does not report network reachability. */
    public String cleanupState() {
        return cleanup.state();
    }

    /**
     * Stop TUN, close original descriptor, stop listener, then stop runtime.
     * All four actions are attempted even if an earlier action fails.
     * Concurrent calls join the same result. A cleanup-failed result is
     * terminal: the host must discard the affected process, not restart it.
     */
    public String stop() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Session cleanup requires a worker");
        }
        return cleanup.close();
    }
}
