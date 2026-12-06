package com.vetroff.necko;

import android.content.Context;
import org.mozilla.gecko.GeckoThread;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoRuntimeSettings;

/** Current GeckoView implementation of the owner-thread engine boundary. */
final class GeckoRuntimeEngine implements RuntimeHostControl.Engine<Context> {
    private final Runnable requireOwner;
    private GeckoRuntime runtime;

    GeckoRuntimeEngine(Runnable requireOwner) {
        this.requireOwner = requireOwner;
    }

    @Override public void start(Context context, Runnable shutdown) {
        requireOwner.run();
        GeckoRuntimeSettings settings = new GeckoRuntimeSettings.Builder()
                .remoteDebuggingEnabled(false)
                .consoleOutput(false)
                .build();
        runtime = GeckoRuntime.create(context, settings);
        runtime.setDelegate(() -> {
            requireOwner.run();
            runtime = null;
            shutdown.run();
        });
    }

    @Override public boolean exists() { return runtime != null; }

    @Override public boolean running() {
        return GeckoThread.isState(GeckoThread.State.RUNNING);
    }

    @Override public boolean terminal() {
        return GeckoThread.isState(GeckoThread.State.CORRUPT_APK)
                || GeckoThread.isState(GeckoThread.State.EXITED)
                || GeckoThread.isState(GeckoThread.State.EXITING)
                || GeckoThread.isState(GeckoThread.State.RESTARTING);
    }

    @Override public void stop() { runtime.shutdown(); }

    // Compatibility diagnostics still require the concrete GeckoView API.
    GeckoRuntime runtime() { return runtime; }
}
