package org.vetroff.necko.bootstrap;

import android.app.Application;
import android.content.Context;
import android.os.Bundle;
import java.io.File;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Disposable offline fixture. It never loads Gecko, accesses a real
 * runtime profile or terminates any other process. STOP deliberately
 * produces an abrupt exit instead of normal shutdown confirmation.
 */
public class ExitLeaseProbeService extends NeckoProcessService {
    static final String WORKSPACE = "vetroff_exit_fixture";
    static final int EXPECTED_EXIT = 73;
    protected boolean recoveryProbe() { return false; }
    private volatile boolean ready;
    private volatile String report = "";
    private void note(String text) { report += text + "\n"; }

    @Override protected ProcessSession.Backend createBackend() {
        return new ProcessSession.Backend() {
            private final CountDownLatch stop = new CountDownLatch(1);
            @Override public int run() throws Exception {
                String suffix = recoveryProbe() ? ":vetroff_exit_recovery_probe" : ":vetroff_exit_probe";
                if (!(getPackageName() + suffix).equals(Application.getProcessName())) return 60;
                File root = getDir(WORKSPACE, Context.MODE_PRIVATE).getCanonicalFile();
                try (ProfileLease lease = ProfileLease.acquire(root)) {
                    note("PASS: эксклюзивная блокировка тестового каталога получена");
                    if (!recoveryProbe()) {
                        ready = true;
                        if (!stop.await(20, TimeUnit.SECONDS)) return 61;
                        ready = false;
                        // Deliberate self-exit in this private test process only.
                        // No finally-based unlock or successful exit reply.
                        System.exit(EXPECTED_EXIT);
                        return 62; // Unreachable on normal VM termination.
                    }
                } finally {
                    ready = false;
                }
                note("PASS: тестовая блокировка освобождена");
                return 0;
            }
            @Override public boolean requestStop() {
                stop.countDown();
                return true;
            }
        };
    }

    @Override protected void appendDiagnostics(Bundle data) {
        data.putInt("process_pid", android.os.Process.myPid());
        data.putString("diagnostic_report", report);
        boolean observed = ready;
        data.putBoolean("profile_ready", observed);
        data.putBoolean("gecko_running", observed);
    }
}
