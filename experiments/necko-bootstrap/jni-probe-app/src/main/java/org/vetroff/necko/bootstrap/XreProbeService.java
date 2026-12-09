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
public final class XreProbeService extends NeckoProcessService {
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

    private static String readOutput(File file) throws IOException {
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
                if (!(getPackageName() + ":vetroff_xre_probe").equals(Application.getProcessName())) {
                    note("FAIL: неверный процесс XRE"); return 40;
                }
                note("PASS: выделенный процесс XRE");
                File root = getDir("vetroff_xre_probe", Context.MODE_PRIVATE).getCanonicalFile();
                lease = ProfileLease.acquire(root);
                boolean clean = false;
                try {
                    File profile = new File(root, "profile");
                    if (!profile.getCanonicalFile().equals(profile) ||
                            (!profile.isDirectory() && !profile.mkdir())) throw new IOException("profile directory");
                    File output = new File(root, "xpcshell-output.txt");
                    if (!output.getCanonicalFile().equals(output)) throw new IOException("output alias");
                    if (output.exists() && !output.delete()) throw new IOException("stale output");
                    File gre = GeckoLoader.getGREDir(XreProbeService.this).getCanonicalFile();
                    if (!gre.isDirectory()) throw new IOException("GRE directory");
                    Bundle extras = new Bundle();
                    extras.putString("env0", "MOZ_CRASHREPORTER_DISABLE=1");
                    extras.putString("env1", "TMPDIR=" + profile.getPath());
                    extras.putString("env2", "XPCSHELL_TEST_PROFILE_DIR=" + profile.getPath());
                    extras.putString("env3", "XPCSHELL_TEST_TEMP_DIR=" + profile.getPath());
                    AtomicReference<Throwable> launchError = new AtomicReference<>();
                    CountDownLatch launched = new CountDownLatch(1);
                    Handler ui = new Handler(Looper.getMainLooper());
                    if (cancelled.get()) { clean = true; return 19; }
                    if (!ui.post(() -> {
                        try {
                            if (cancelled.get()) throw new IllegalStateException("cancelled");
                            GeckoAppShell.setApplicationContext(getApplicationContext());
                            GeckoThread.InitInfo info = GeckoThread.InitInfo.builder()
                                    .args(new String[] {"-xpcshell", "-g", gre.getPath(), "-a", gre.getPath(),
                                            "--greomni", getApplicationInfo().sourceDir, "-e", SCRIPT})
                                    .extras(extras)
                                    .prefs(Collections.<String, Object>singletonMap("toolkit.shutdown.fastShutdownStage", 0))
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
                    while (SystemClock.elapsedRealtime() < deadline) {
                        Thread thread = ThreadUtils.sGeckoThread;
                        if (thread != null && !thread.isAlive() && GeckoThread.isState(GeckoThread.State.EXITED)) {
                            clean = true;
                            break;
                        }
                        if (cancelled.get()) return 19;
                        Thread.sleep(100);
                    }
                    if (!clean) { note("FAIL: XRE не подтвердил завершение"); return 43; }
                    String shell = readOutput(output);
                    note("Вывод XRE:\n" + shell.trim());
                    java.util.List<String> lines = Arrays.asList(shell.split("\\r?\\n"));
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
                    if (clean && lease != null) { lease.close(); lease = null; }
                }
            }
            @Override public boolean requestStop() {
                cancelled.set(true);
                return true; // No forced shutdown of partially initialized XRE.
            }
        };
    }

    @Override protected void appendDiagnostics(Bundle data) {
        data.putInt("process_pid", android.os.Process.myPid());
        data.putString("diagnostic_report", report);
    }
}
