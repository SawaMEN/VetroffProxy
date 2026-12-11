package org.vetroff.necko.bootstrap;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoRuntimeSettings;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Reference host using Mozilla's supported GeckoView lifecycle.
 * This is a control experiment, not the standalone extracted XPCOM backend.
 * Run only in the dedicated process, never alongside another Gecko runtime.
 * No networking module or readiness assertion is included.
 */
public final class OfficialGeckoBackend implements ProcessSession.Backend {
    private final Context app;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicBoolean entered = new AtomicBoolean();
    private final AtomicBoolean stop = new AtomicBoolean();
    private final CountDownLatch terminal = new CountDownLatch(1);
    // Retained until confirmed exit, or process retirement on ambiguous failure.
    private AndroidHostPreparation workspace;
    private Throwable failure;
    private boolean clean;
    // Access on the UI thread only.
    private GeckoRuntime runtime;
    private boolean shutdownSent;

    public OfficialGeckoBackend(Context context) {
        app = Objects.requireNonNull(context.getApplicationContext());
    }

    @Override public int run() throws Exception {
        if (!entered.compareAndSet(false, true)) {
            throw new IllegalStateException("one runtime attempt");
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("worker required");
        }
        workspace = AndroidHostPreparation.acquire(app);
        try {
            prepareFullShutdownProfile(workspace.profile);
        } catch (IOException | RuntimeException ex) {
            workspace.close();
            throw ex;
        }
        if (!ui.post(this::startOnUi)) {
            workspace.close();
            throw new IllegalStateException("UI dispatch unavailable");
        }
        terminal.await();
        if (clean) workspace.close();
        if (failure != null) {
            throw new IllegalStateException("official Gecko startup/shutdown failed", failure);
        }
        return 0;
    }

    // The profile is private to this diagnostic app and protected by its lease.
    // Disable Mozilla's immediate-exit optimization for this comparison only.
    // A normal run still has to deliver the actual Gecko shutdown delegate.
    private static void prepareFullShutdownProfile(File profile) throws IOException {
        File userPrefs = new File(profile, "user.js");
        if (!userPrefs.getCanonicalFile().equals(userPrefs)) {
            throw new IOException("unexpected diagnostic preference alias");
        }
        byte[] prefs = ("// Vetroff diagnostic profile only\n"
                + "user_pref(\"toolkit.shutdown.fastShutdownStage\", 0);\n"
                + "user_pref(\"network.captive-portal-service.enabled\", false);\n"
                + "user_pref(\"network.connectivity-service.enabled\", false);\n")
                .getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream stream = new FileOutputStream(userPrefs)) {
            stream.write(prefs);
            stream.getFD().sync();
        }
    }

    private void startOnUi() {
        if (stop.get()) {
            clean = true;
            terminal.countDown();
            return;
        }
        try {
            GeckoRuntimeSettings settings = new GeckoRuntimeSettings.Builder()
                    .arguments(new String[] {"-profile", workspace.profile.getPath()})
                    .build();
            runtime = GeckoRuntime.create(app, settings);
            runtime.setDelegate(() -> {
                clean = true;
                runtime = null;
                terminal.countDown();
            });
            if (stop.get()) stopOnUi();
        } catch (RuntimeException | LinkageError ex) {
            failure = ex;
            terminal.countDown();
            // The process may contain a partially initialized runtime.
            // Retain the profile lease and require process retirement.
        }
    }

    @Override public boolean requestStop() {
        stop.set(true);
        return ui.post(this::stopOnUi);
    }

    private void stopOnUi() {
        if (runtime == null || shutdownSent) return;
        shutdownSent = true;
        try {
            runtime.shutdown();
        } catch (RuntimeException | LinkageError ex) {
            failure = ex;
            terminal.countDown();
        }
    }
}
