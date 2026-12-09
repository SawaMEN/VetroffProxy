package org.vetroff.necko.bootstrap;

import android.app.Application;
import android.os.Bundle;
import android.util.Log;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Tests ART native lookup in a disposable process; never starts XRE or networking. */
public final class JniProbeService extends NeckoProcessService {
    private volatile String report = "";
    private void note(String s) { report += s + "\n"; }
    private static native boolean nativeRegisterFixture();
    private static native boolean nativeAwaitFixture();
    @Override protected ProcessSession.Backend createBackend() {
        return new ProcessSession.Backend() {
            private final AtomicBoolean cancelled = new AtomicBoolean();
            @Override public int run() {
                if (!(getPackageName() + ":vetroff_jni_probe").equals(Application.getProcessName())) {
                    return 10;
                }
                note("PASS: выделенный процесс JNI");
                if (cancelled.get()) return 19;
                try {
                    System.loadLibrary("mozglue");
                } catch (RuntimeException | LinkageError ex) {
                    Log.e("NeckoJniProbe", "mozglue load failed", ex);
                    return 11;
                }
                note("PASS: загрузка mozglue");
                if (cancelled.get()) return 19;
                try {
                    System.loadLibrary("xul");
                } catch (RuntimeException | LinkageError ex) {
                    Log.e("NeckoJniProbe", "libxul load failed", ex);
                    return 12;
                }
                note("PASS: загрузка libxul");
                if (cancelled.get()) return 19;
                NativeProcessBackend bridge = new NativeProcessBackend();
                try {
                    // There is deliberately no registered backend. Both calls
                    // must fail closed without starting Gecko or consuming a run.
                    int first = bridge.run();
                    boolean stop = bridge.requestStop();
                    int second = bridge.run();
                    if (first != -1000 || second != -1000 || stop) {
                        Log.e("NeckoJniProbe", "unexpected results: " + first + "/" + stop + "/" + second);
                        return 14;
                    }
                    if (cancelled.get()) return 19;
                    note("PASS: незарегистрированный JNI: run=-1000, stop=false, repeat=-1000");
                    if (!nativeRegisterFixture() || nativeRegisterFixture()) return 15;
                    note("PASS: регистрация и запрет повторной регистрации");
                    AtomicInteger controllerResult = new AtomicInteger(16);
                    Thread controller = new Thread(() -> {
                        try {
                            if (!nativeAwaitFixture()) return;
                            if (bridge.run() != -1001) { controllerResult.set(17); return; }
                            controllerResult.set(bridge.requestStop() ? 0 : 18);
                        } catch (RuntimeException | LinkageError ex) {
                            Log.e("NeckoJniProbe", "fixture controller failed", ex);
                            controllerResult.set(13);
                        } finally {
                            bridge.requestStop();
                        }
                    }, "VetroffJniProbeController");
                    controller.start();
                    int runResult = bridge.run();
                    try {
                        controller.join(7000);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                        return 19;
                    }
                    if (controller.isAlive()) return 16;
                    if (controllerResult.get() != 0) return controllerResult.get();
                    note("PASS: вход в нативный цикл, запрет параллельного запуска, STOP");
                    if (runResult != 0) {
                        Log.e("NeckoJniProbe", "fixture run result: " + runResult);
                        return 20;
                    }
                    note("PASS: завершение нативного цикла, код 0");
                    if (bridge.run() != -1001 || !bridge.requestStop() || nativeRegisterFixture()) {
                        return 21;
                    }
                    note("PASS: запрет повторного запуска после завершения");
                } catch (RuntimeException | LinkageError ex) {
                    Log.e("NeckoJniProbe", "JNI lookup or call failed", ex);
                    return 13;
                }
                return cancelled.get() ? 19 : 0;
            }
            @Override public boolean requestStop() {
                cancelled.set(true);
                return true; // Cooperative only; native loader is not interrupted.
            }
        };
    }

    @Override protected void appendDiagnostics(Bundle data) {
        data.putInt("process_pid", android.os.Process.myPid());
        data.putString("diagnostic_report", report);
    }
}
