package org.vetroff.necko.bootstrap;

import android.app.Application;
import android.content.Context;
import android.os.Bundle;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/** Local verifier/lease contract checks; no runtime or network. */
public final class HostProbeService extends NeckoProcessService {
    private volatile String report = "";
    private volatile boolean cancelled;
    private void note(String s) { report += s + "\n"; }

    @Override protected ProcessSession.Backend createBackend() {
        return new ProcessSession.Backend() {
            @Override public int run() {
                if (!(getPackageName() + ":vetroff_host_probe").equals(Application.getProcessName())) {
                    note("FAIL: выделенный процесс"); return 10;
                }
                note("PASS: выделенный процесс");
                final File root;
                try {
                    root = getDir("vetroff_host_probe", Context.MODE_PRIVATE).getCanonicalFile();
                } catch (IOException | RuntimeException ex) {
                    note("FAIL: приватный каталог: " + ex.getClass().getSimpleName());
                    return 30;
                }
                int errors = 0;
                try {
                    try (ProfileLease lease = ProfileLease.acquire(root)) {
                        boolean rejected = false;
                        try (ProfileLease unexpected = ProfileLease.acquire(root)) {
                            // Must reject a duplicate lease.
                        } catch (IOException expected) { rejected = true; }
                        if (!rejected) throw new IOException("duplicate lease accepted");
                    }
                    try (ProfileLease again = ProfileLease.acquire(root)) { }
                    note("PASS: блокировка профиля, отказ повторного захвата, освобождение");
                } catch (IOException | RuntimeException ex) {
                    note("FAIL: блокировка профиля: " + ex.getClass().getSimpleName());
                    errors++;
                }
                if (cancelled) return 19;
                File fixture = new File(root, "verify-probe.bin");
                try {
                    if (!fixture.getCanonicalFile().equals(fixture)) throw new IOException("alias");
                    try (FileOutputStream stream = new FileOutputStream(fixture)) {
                        stream.write(new byte[] {97, 98, 99});
                    }
                    String sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
                    RuntimeArtifactVerifier.verify(root, fixture.getName(), sha, false);
                    note("PASS: проверка SHA-256 тестового файла");
                    boolean badDigest = false, badElf = false, badPath = false;
                    try { RuntimeArtifactVerifier.verify(root, fixture.getName(), sha.replace('b', 'c'), false); }
                    catch (IOException expected) { badDigest = true; }
                    try { RuntimeArtifactVerifier.verify(root, fixture.getName(), sha, true); }
                    catch (IOException expected) { badElf = true; }
                    try { RuntimeArtifactVerifier.verify(root, "../verify-probe.bin", sha, false); }
                    catch (IOException expected) { badPath = true; }
                    note((badDigest ? "PASS" : "FAIL") + ": отказ неверного SHA-256");
                    note((badElf ? "PASS" : "FAIL") + ": отказ не-ELF файла");
                    note((badPath ? "PASS" : "FAIL") + ": отказ выхода за каталог");
                    if (!badDigest || !badElf || !badPath) errors++;
                } catch (IOException | RuntimeException ex) {
                    note("FAIL: проверка файлов: " + ex.getClass().getSimpleName());
                    errors++;
                } finally { fixture.delete(); }
                return cancelled ? 19 : errors == 0 ? 0 : 30;
            }
            @Override public boolean requestStop() { cancelled = true; return true; }
        };
    }

    @Override protected void appendDiagnostics(Bundle data) {
        data.putInt("process_pid", android.os.Process.myPid());
        data.putString("diagnostic_report", report);
    }
}
