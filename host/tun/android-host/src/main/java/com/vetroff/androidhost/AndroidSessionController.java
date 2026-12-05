package com.vetroff.androidhost;

import android.os.Looper;
import android.os.ParcelFileDescriptor;
import com.vetroff.androidtun.Session;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Worker-side Android resource adapter. The caller retains VpnService consent,
 * routing, and the platform-specific runtime/listener implementation.
 */
public final class AndroidSessionController {
    public interface DescriptorFactory {
        // Transfer an original descriptor on success. On failure release any
        // partially acquired descriptor before throwing.
        ParcelFileDescriptor establish() throws Exception;
    }

    public interface NativeStarter {
        // Start the native TUN session using the borrowed descriptor number.
        // Never detach or close the original descriptor.
        Session start(int fd) throws Exception;
    }

    private final SessionController controller;
    private final AtomicReference<Session> liveNative = new AtomicReference<>();

    public AndroidSessionController(SessionController.Stage runtime,
            SessionController.Stage listener, DescriptorFactory descriptor,
            NativeStarter nativeStarter) {
        this(runtime, listener, descriptor, nativeStarter, (stage, phase) -> {});
    }

    public AndroidSessionController(SessionController.Stage runtime,
            SessionController.Stage listener, DescriptorFactory descriptor,
            NativeStarter nativeStarter, SessionController.StageObserver observer) {
        Objects.requireNonNull(descriptor);
        Objects.requireNonNull(nativeStarter);
        OwnedResourceStage<ParcelFileDescriptor> tunDescriptor = new OwnedResourceStage<>(
                descriptor::establish, ParcelFileDescriptor::close, false);
        OwnedResourceStage<Session> nativeSession = new OwnedResourceStage<>(
                () -> nativeStarter.start(tunDescriptor.get().getFd()),
                Session::stop, true);
        SessionController.Stage checkedSession = new SessionController.Stage() {
            @Override public void start() throws Exception {
                nativeSession.start();
                if (!nativeSession.get().running()) {
                    throw new IllegalStateException("Native session not running");
                }
                liveNative.set(nativeSession.get());
            }

            @Override public void stop() throws Exception {
                liveNative.set(null);
                nativeSession.stop();
            }
        };
        controller = new SessionController(runtime, listener, tunDescriptor, checkedSession, observer);
    }

    private static void requireWorker() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("Session operation requires a worker");
        }
    }

    /** Local controller state, not a remote connection health check. */
    public String state() {
        return controller.state();
    }

    /** Worker-side native liveness snapshot, not remote reachability. */
    public boolean nativeRunning() {
        requireWorker();
        Session session = liveNative.get();
        return session != null && session.running();
    }

    /** Worker-side aggregate traffic snapshot. */
    public String trafficJSON() {
        requireWorker();
        Session session = liveNative.get();
        return session == null ? "{}" : session.trafficJSON();
    }

    public String start() {
        requireWorker();
        return controller.start();
    }

    /** May be called on the main thread; worker stop still must follow. */
    public void requestStop() {
        controller.requestStop();
    }

    public String stop() {
        requireWorker();
        return controller.stop();
    }
}
