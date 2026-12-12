package org.vetroff.necko.bootstrap;

import android.app.Application;
import android.content.Context;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import org.mozilla.gecko.GeckoAppShell;
import org.mozilla.gecko.GeckoThread;
import org.mozilla.gecko.mozglue.GeckoLoader;
import org.mozilla.gecko.util.ThreadUtils;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** Runs Mozilla's actual XRE_XPCShellMain, not GeckoRuntime.create or the extracted adapter. */
public class XreProbeService extends NeckoProcessService {
    protected boolean extractedProbe() { return false; }
    protected boolean loopbackProbe() { return false; }
    protected boolean loopbackBatchProbe() { return false; }
    protected boolean loopbackFailureProbe() { return false; }
    protected boolean lifecycleProbe() { return false; }
    protected boolean lifecycleReuseProbe() { return false; }
    private volatile boolean hostReady;
    private volatile String report = "";
    private void note(String text) { report += text + "\n"; }
    private static final String SCRIPT =
            "var Cc=Components.classes, Ci=Components.interfaces;"
            + "Cc['@mozilla.org/preferences-service;1'].getService(Ci.nsIPrefBranch)"
            + ".setIntPref('toolkit.shutdown.fastShutdownStage',0);"
            + "var io=Cc['@mozilla.org/network/io-service;1'].getService(Ci.nsIIOService);"
            + "if(!io) throw Error('missing IO service');"
            + "print('VETROFF_IO_SERVICE=PASS');"
            + "var uri=io.newURI('https://example.invalid/vetroff-offline');"
            + "if(uri.scheme!='https'||uri.host!='example.invalid') throw Error('URI mismatch');"
            + "print('VETROFF_URI=PASS');";

    static String readOutput(File file) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[4096];
            for (int n; (n = in.read(buffer)) != -1;) {
                if (bytes.size() + n > 65536) throw new IOException("shell output too large");
                bytes.write(buffer, 0, n);
            }
        }
        return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
    }

    @Override protected ProcessSession.Backend createBackend() {
        return new ProcessSession.Backend() {
            private final AtomicBoolean cancelled = new AtomicBoolean();
            // Keep the lease on ambiguous exits; only process retirement can recover.
            private ProfileLease lease;
            @Override public int run() throws Exception {
                final boolean extracted = extractedProbe();
                final boolean network = loopbackProbe();
                final boolean batch = loopbackBatchProbe();
                final boolean failureBatch = loopbackFailureProbe();
                final boolean hold = lifecycleProbe();
                final boolean reuse = lifecycleReuseProbe();
                final String process = reuse ? "vetroff_lifecycle_reuse_probe" : hold ? "vetroff_lifecycle_probe" : failureBatch ? "vetroff_failure_probe" : batch ? "vetroff_batch_probe" : network ? "vetroff_loopback_probe" : extracted ? "vetroff_extracted_probe" : "vetroff_xre_probe";
                if (!(getPackageName() + ":" + process).equals(Application.getProcessName())) {
                    note("FAIL: неверный процесс XRE"); return 40;
                }
                note("PASS: выделенный процесс XRE");
                File root = getDir(reuse ? "vetroff_lifecycle_probe" : process, Context.MODE_PRIVATE).getCanonicalFile();
                lease = ProfileLease.acquire(root);
                if (hold) note("PASS: эксклюзивная блокировка рабочего каталога получена");
                boolean clean = false;
                try (LoopbackFixture fixture = network && !failureBatch ? new LoopbackFixture(batch) : null;
                     LoopbackFailureFixture failureFixture = failureBatch ? new LoopbackFailureFixture() : null) {
                    File profile = new File(root, "profile");
                    if (!profile.getCanonicalFile().equals(profile) ||
                            (!profile.isDirectory() && !profile.mkdir())) throw new IOException("profile directory");
                    File output = new File(root, "xpcshell-output-" + android.os.Process.myPid() + ".txt");
                    if (!output.getCanonicalFile().equals(output)) throw new IOException("output alias");
                    if (output.exists() && !output.delete()) throw new IOException("stale output");
                    File gre = GeckoLoader.getGREDir(XreProbeService.this).getCanonicalFile();
                    if (!gre.isDirectory()) throw new IOException("GRE directory");
                    Bundle extras = new Bundle();
                    extras.putString("env0", "MOZ_CRASHREPORTER_DISABLE=1");
                    extras.putString("env1", "TMPDIR=" + profile.getPath());
                    extras.putString("env2", "XPCSHELL_TEST_PROFILE_DIR=" + profile.getPath());
                    extras.putString("env3", "XPCSHELL_TEST_TEMP_DIR=" + profile.getPath());
                    final String[] extractedArgs = hold
                            ? new String[] {"-xpcshell", "--vetroff-extracted-probe", gre.getPath(), profile.getPath(), getApplicationInfo().sourceDir, "hold"}
                            : failureBatch
                            ? new String[] {"-xpcshell", "--vetroff-extracted-probe", gre.getPath(), profile.getPath(), getApplicationInfo().sourceDir, Integer.toString(failureFixture.port()), "4"}
                            : batch
                            ? new String[] {"-xpcshell", "--vetroff-extracted-probe", gre.getPath(), profile.getPath(), getApplicationInfo().sourceDir, Integer.toString(fixture.port()), "3"}
                            : network ? new String[] {"-xpcshell", "--vetroff-extracted-probe", gre.getPath(), profile.getPath(), getApplicationInfo().sourceDir, Integer.toString(fixture.port())}
                            : new String[] {"-xpcshell", "--vetroff-extracted-probe", gre.getPath(), profile.getPath(), getApplicationInfo().sourceDir};
                    if (network) note("Loopback fixture: 127.0.0.1:" + (failureBatch ? failureFixture.port() : fixture.port()));
                    java.util.Map<String, Object> prefs = new java.util.HashMap<>();
                    prefs.put("toolkit.shutdown.fastShutdownStage", 0);
                    prefs.put("network.captive-portal-service.enabled", false);
                    prefs.put("network.connectivity-service.enabled", false);
                    AtomicReference<Throwable> launchError = new AtomicReference<>();
                    CountDownLatch launched = new CountDownLatch(1);
                    Handler ui = new Handler(Looper.getMainLooper());
                    if (cancelled.get()) { clean = true; return 19; }
                    if (hold) {
                        // Only the offline lifecycle probe needs Java native lookup.
                        // Register both libraries with ART before GeckoThread starts,
                        // using the order already exercised in the JNI fixture.
                        try {
                            System.loadLibrary("mozglue");
                            System.loadLibrary("xul");
                            if (new NativeProcessBackend().requestStop()) {
                                note("FAIL: JNI bridge unexpectedly registered before launch");
                                return 47;
                            }
                            note("PASS: ART JNI lookup before launch; bridge unregistered");
                        } catch (RuntimeException | LinkageError ex) {
                            note("FAIL: ART JNI lookup: " + ex.getClass().getName() + ": " + ex.getMessage());
                            android.util.Log.e("NeckoLifecycleProbe", "ART lookup failed", ex);
                            return 48;
                        }
                    }
                    if (!ui.post(() -> {
                        try {
                            if (cancelled.get()) throw new IllegalStateException("cancelled");
                            GeckoAppShell.setApplicationContext(getApplicationContext());
                            GeckoThread.InitInfo info = GeckoThread.InitInfo.builder()
                                    .args(extracted ? extractedArgs
                                            : new String[] {"-xpcshell", "-g", gre.getPath(), "-a", gre.getPath(),
                                            "--greomni", getApplicationInfo().sourceDir, "-e", SCRIPT})
                                    .extras(extras)
                                    .prefs(prefs)
                                    .flags(GeckoThread.FLAG_DISABLE_LOW_MEMORY_DETECTION)
                                    .fds(new int[] {-1, -1})
                                    .outFilePath(output.getPath())
                                    .build();
                            if (!GeckoThread.init(info) || !GeckoThread.launch()) {
                                throw new IllegalStateException("GeckoThread rejected launch");
                            }
                        } catch (RuntimeException | LinkageError ex) {
                            launchError.set(ex);
                        } finally { launched.countDown(); }
                    })) return 41;
                    if (!launched.await(10, TimeUnit.SECONDS)) return 42;
                    if (launchError.get() != null) {
                        note("FAIL: запуск GeckoThread: " + launchError.get());
                        return 41;
                    }
                    note("PASS: GeckoThread запущен в режиме xpcshell");
                    long deadline = SystemClock.elapsedRealtime() + 45_000;
                    boolean readyObserved = false;
                    boolean stopForwarded = false;
                    while (SystemClock.elapsedRealtime() < deadline) {
                        Thread thread = ThreadUtils.sGeckoThread;
                        if (thread != null && !thread.isAlive() && GeckoThread.isState(GeckoThread.State.EXITED)) {
                            clean = true;
                            break;
                        }
                        if (hold) {
                            if (!readyObserved && thread != null && thread.isAlive() && output.isFile()) {
                                String partial = readOutput(output);
                                if (partial.contains("VETROFF_EXTRACTED_HOLD_READY=PASS\n")) {
                                    readyObserved = true;
                                    note("PASS: нативный цикл готов к команде хоста");
                                    if (reuse) note(resourceSample("READY"));
                                    hostReady = true;
                                }
                            }
                            if (cancelled.get() && readyObserved && !stopForwarded) {
                                hostReady = false;
                                if (reuse) note(resourceSample("BEFORE_STOP"));
                                try {
                                    if (!new NativeProcessBackend().requestStop()) {
                                        note("FAIL: JNI STOP не принят");
                                        note("Нативный журнал до сбоя:\n" + readOutput(output).trim());
                                        return 46;
                                    }
                                } catch (RuntimeException | LinkageError ex) {
                                    note("FAIL: JNI STOP: " + ex.getClass().getName() + ": " + ex.getMessage());
                                    android.util.Log.e("NeckoLifecycleProbe", "JNI STOP failed", ex);
                                    note("Нативный журнал до сбоя:\n" + readOutput(output).trim());
                                    return 49;
                                }
                                stopForwarded = true;
                                note("PASS: команда хоста передана через JNI STOP");
                            }
                        } else if (cancelled.get()) return 19;
                        Thread.sleep(100);
                    }
                    if (!clean) {
                        note("FAIL: XRE не подтвердил завершение");
                        if (output.isFile()) note("Нативный журнал до тайм-аута:\n" + readOutput(output).trim());
                        return 43;
                    }
                    if (reuse) note(resourceSample("AFTER_EXIT"));
                    String shell = readOutput(output);
                    note("Вывод XRE:\n" + shell.trim());
                    java.util.List<String> lines = Arrays.asList(shell.split("\\r?\\n"));
                    if (extracted) {
                        String[] markers = {"VETROFF_EXTRACTED_REGISTER=PASS",
                                "VETROFF_EXTRACTED_PLATFORM=PASS", "VETROFF_EXTRACTED_XPCOM=PASS",
                                "VETROFF_EXTRACTED_URI=PASS", "VETROFF_EXTRACTED_EVENT=PASS",
                                hold ? "VETROFF_EXTRACTED_HOLD_DRAIN=PASS" : "VETROFF_EXTRACTED_STOP=PASS",
                                "VETROFF_EXTRACTED_DEACTIVATE=PASS",
                                "VETROFF_EXTRACTED_ABI_RESULT=0", "VETROFF_EXTRACTED_SHUTDOWN=PASS",
                                "VETROFF_XPCSHELL_EXIT=0"};
                        boolean ok = true;
                        for (String marker : markers) {
                            boolean found = lines.contains(marker);
                            note((found ? "PASS: " : "FAIL: ") + marker);
                            ok &= found;
                        }
                        if (hold) {
                            boolean controlled = readyObserved && stopForwarded && cancelled.get()
                                    && lines.contains("VETROFF_EXTRACTED_HOLD_READY=PASS");
                            note((controlled ? "PASS: " : "FAIL: ") + "START/READY/STOP через Binder и JNI");
                            ok &= controlled;
                        } else if (failureBatch) {
                            for (String marker : new String[] {"VETROFF_PARALLEL_OPEN_4=PASS",
                                    "VETROFF_PARALLEL_SUCCESS=PASS", "VETROFF_TRUNCATED=PASS",
                                    "VETROFF_CANCELLED=PASS", "VETROFF_DEADLINE=PASS",
                                    "VETROFF_FAILURE_BATCH=PASS"}) {
                                boolean found = lines.contains(marker);
                                note((found ? "PASS: " : "FAIL: ") + marker);
                                ok &= found;
                            }
                            boolean served = failureFixture.awaitSuccess();
                            note((served ? "PASS: " : "FAIL: ") + "локальный сервер: " + failureFixture.result());
                            ok &= served;
                        } else if (network) {
                            for (String marker : new String[] {"VETROFF_LOOPBACK_OPEN=PASS",
                                    "VETROFF_LOOPBACK_HTTP_200=PASS", "VETROFF_LOOPBACK_BODY=PASS"}) {
                                boolean found = lines.contains(marker);
                                note((found ? "PASS: " : "FAIL: ") + marker);
                                ok &= found;
                            }
                            if (batch) {
                                for (String marker : new String[] {"VETROFF_LOOPBACK_HTTP_404=PASS",
                                        "VETROFF_LOOPBACK_BATCH_STEP=1", "VETROFF_LOOPBACK_BATCH_STEP=2",
                                        "VETROFF_LOOPBACK_BATCH_STEP=3", "VETROFF_LOOPBACK_BATCH=PASS"}) {
                                    boolean found = lines.contains(marker);
                                    note((found ? "PASS: " : "FAIL: ") + marker);
                                    ok &= found;
                                }
                            }
                            boolean served = fixture.awaitSuccess();
                            note((served ? "PASS: " : "FAIL: ") + "локальный HTTP-сервер: " + fixture.result());
                            ok &= served;
                        }
                        return ok ? 0 : 45;
                    }
                    boolean io = lines.contains("VETROFF_IO_SERVICE=PASS");
                    boolean uri = lines.contains("VETROFF_URI=PASS");
                    boolean shutdown = lines.contains("VETROFF_XPCOM_SHUTDOWN=0x00000000");
                    boolean exit = lines.contains("VETROFF_XPCSHELL_EXIT=0");
                    note((io ? "PASS" : "FAIL") + ": получение реального Necko IO Service");
                    note((uri ? "PASS" : "FAIL") + ": создание URI без запроса");
                    note((shutdown ? "PASS" : "FAIL") + ": NS_ShutdownXPCOM");
                    note((exit ? "PASS" : "FAIL") + ": код возврата XRE_XPCShellMain");
                    return io && uri && shutdown && exit ? 0 : 44;
                } finally {
                    hostReady = false;
                    if (clean && lease != null) {
                        lease.close();
                        lease = null;
                        if (hold) note("PASS: блокировка рабочего каталога освобождена");
                    }
                }
            }
            @Override public boolean requestStop() {
                cancelled.set(true);
                return true; // No forced shutdown of partially initialized XRE.
            }
        };
    }

    // Observations only: cached pages, Java GC and background Android
    // threads make single-run deltas unsuitable as leak assertions.
    private static String resourceSample(String stage) {
        try {
            String[] fds = new File("/proc/self/fd").list();
            String[] tasks = new File("/proc/self/task").list();
            return "RESOURCES " + stage + ": PSS_KiB=" + android.os.Debug.getPss()
                    + "; fd=" + (fds == null ? "unavailable" : Integer.toString(fds.length))
                    + "; threads=" + (tasks == null ? "unavailable" : Integer.toString(tasks.length));
        } catch (RuntimeException ex) {
            return "RESOURCES " + stage + ": unavailable (" + ex.getClass().getSimpleName() + ")";
        }
    }

    @Override protected void appendDiagnostics(Bundle data) {
        data.putInt("process_pid", android.os.Process.myPid());
        data.putString("diagnostic_report", report);
        if (lifecycleProbe()) {
            boolean ready = hostReady;
            data.putBoolean("profile_ready", ready);
            data.putBoolean("gecko_running", ready);
        }
    }
}
