package org.vetroff.necko.bootstrap;

import android.app.Activity;
import com.vetroff.necko.IsolatedRuntimeLifecycle;
import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Runs independent local checks sequentially, with one cumulative report. */
public final class JniProbeActivity extends Activity {
    private static final String[] NAMES = {"Подготовка файлов и профиля", "JNI и тестовый нативный движок", "Контроль GeckoView", "XRE/XPCOM без GeckoRuntime", "Собственный извлечённый XPCOM-адаптер", "Necko: локальный HTTP-запрос", "Necko: три запроса и HTTP-ошибка", "Necko: параллельные запросы и транспортные сбои", "Android-хост: START / READY / STOP", "Android-хост: повторный запуск и стабильность", "Android-хост: потеря процесса при STOP (офлайн)", "Android-хост: восстановление тестовой блокировки"};
    private static final String[] SUFFIX = {":vetroff_host_probe", ":vetroff_jni_probe", ":vetroff_necko", ":vetroff_xre_probe", ":vetroff_extracted_probe", ":vetroff_loopback_probe", ":vetroff_batch_probe", ":vetroff_failure_probe", ":vetroff_lifecycle_probe", ":vetroff_lifecycle_reuse_probe", ":vetroff_exit_probe", ":vetroff_exit_recovery_probe"};
    private enum Phase { IDLE, BIND, CHECK, START, WAIT_READY, STOP, WAIT_EXIT, EXIT_EVIDENCE, BETWEEN, DONE }
    private Phase phase = Phase.IDLE;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private NeckoProcessClient client;
    private TextView output;
    private Button start;
    private int group = -1, passed, failed, skipped, generation, pid;
    private long begun, deadline, stopping, wallStart;
    private String seen = "";
    private IsolatedRuntimeLifecycle isolated;
    private int priorLifecyclePid, stableSamples, exitedFixturePid;
    private boolean fixtureExitArmed, fixtureExitConfirmed;
    private long stableSince;
    private static final long STABILITY_MS = 15_000;
    private final Runnable poll = () -> send(NeckoProcessService.STATUS);
    private final Runnable next = this::nextGroup;
    private final Runnable watchdog = this::checkLifecycleDeadline;

    private void checkLifecycleDeadline() {
        if (isolated == null || phase == Phase.DONE || phase == Phase.BETWEEN
                || phase == Phase.EXIT_EVIDENCE || phase == Phase.BIND || phase == Phase.CHECK) return;
        isolated.tick(SystemClock.elapsedRealtime());
        if ("failed".equals(isolated.state())) {
            complete(false, "Изолированный runtime: " + isolated.failureReason());
            return;
        }
        ui.postDelayed(watchdog, 100);
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int p = (int) (24 * getResources().getDisplayMetrics().density);
        layout.setPadding(p, p, p, p);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(layout);
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            scroll.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return insets;
            });
        } else scroll.setFitsSystemWindows(true);
        TextView title = new TextView(this);
        title.setText("Единая диагностика Necko");
        title.setTextSize(20);
        layout.addView(title);
        start = new Button(this);
        start.setText("Запустить все проверки");
        start.setOnClickListener(v -> begin());
        layout.addView(start);
        Button copy = new Button(this);
        copy.setText("Копировать полный отчёт");
        copy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Necko report", output.getText()));
        });
        layout.addView(copy);
        output = new TextView(this);
        output.setTextIsSelectable(true);
        output.setText("Necko Diagnostic Suite 0.15\nAndroid " + Build.VERSION.RELEASE
            + " (API " + Build.VERSION.SDK_INT + ")\nABI: " + java.util.Arrays.toString(Build.SUPPORTED_ABIS)
            + "\nДвенадцать диагностических блоков. Сетевой тест: только локальный HTTP.\n");
        layout.addView(output);
        setContentView(scroll);
        scroll.requestApplyInsets();
        if (state != null && state.getBoolean("attempted")) {
            phase = Phase.DONE;
            start.setEnabled(false);
            output.setText(state.getString("report", "Сессия прервана."));
            log("Для нового теста принудительно остановите приложение.");
        }
    }

    private void log(String s) { output.append(s + "\n"); }

    private void begin() {
        if (phase != Phase.IDLE) return;
        start.setEnabled(false);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        nextGroup();
    }

    private void nextGroup() {
        if (phase == Phase.DONE) return;
        if (++group >= NAMES.length) { finishSuite(); return; }
        seen = "";
        isolated = group >= 8 && group <= 10 ? new IsolatedRuntimeLifecycle() : null;
        stableSince = 0;
        stableSamples = 0;
        pid = 0;
        begun = SystemClock.elapsedRealtime();
        wallStart = System.currentTimeMillis();
        phase = Phase.BIND;
        final int token = ++generation;
        log("\n[" + (group + 1) + "/" + NAMES.length + "] " + NAMES[group]);
        Class<? extends NeckoProcessService> service = group == 0 ? HostProbeService.class :
            group == 1 ? JniProbeService.class : group == 2 ? OfficialGeckoService.class : group == 3 ? XreProbeService.class : group == 4 ? ExtractedProbeService.class : group == 5 ? LoopbackProbeService.class : group == 6 ? LoopbackBatchProbeService.class : group == 7 ? LoopbackFailureProbeService.class : group == 8 ? LifecycleProbeService.class : group == 9 ? LifecycleReuseProbeService.class : group == 10 ? ExitLeaseProbeService.class : ExitRecoveryProbeService.class;
        if (group >= 10 && Build.VERSION.SDK_INT < 30) {
            skipGroup("Для подтверждения завершения процесса требуется Android 11+");
            return;
        }
        if (group == 11 && !fixtureExitConfirmed) {
            skipGroup("Завершение тестового процесса не подтверждено; восстановление запрещено");
            return;
        }
        if (group == 9 && priorLifecyclePid <= 0) {
            complete(false, "Предыдущая сессия не подтвердила завершение; повторный запуск запрещён");
            return;
        }
        client = new NeckoProcessClient(this, service, 10_000, new NeckoProcessClient.Listener() {
            @Override public void onConnected() {
                if (token != generation || phase != Phase.BIND) return;
                phase = Phase.CHECK;
                send(NeckoProcessService.STATUS);
            }
            @Override public void onReply(int id, int result, String state, Integer exit, boolean bad) {
                if (token == generation) reply(result, state, exit, bad, false, false);
            }
            @Override public void onReplyWithDiagnostics(int id, int result, String state,
                    Integer exit, boolean bad, boolean ready, boolean running) {
                if (token == generation) reply(result, state, exit, bad, ready, running);
            }
            @Override public void onDisconnected(String reason) {
                if (token == generation) disconnected(reason);
            }
        });
        client.bind();
    }

    private void send(int cmd) {
        if (phase == Phase.DONE || phase == Phase.BETWEEN || phase == Phase.EXIT_EVIDENCE || client == null) return;
        int token = generation;
        if (client.send(cmd) == 0 && token == generation && phase != Phase.EXIT_EVIDENCE
                && phase != Phase.BETWEEN && phase != Phase.DONE) complete(false, "Команда не отправлена");
    }

    private void readReport() {
        if (client == null) return;
        String s = client.diagnosticReport();
        if (s.startsWith(seen)) output.append(s.substring(seen.length()));
        else if (!s.equals(seen)) log(s);
        seen = s;
    }

    private void reply(int result, String state, Integer exit, boolean bad, boolean ready, boolean running) {
        if (phase == Phase.DONE || phase == Phase.BETWEEN) return;
        readReport();
        if (result != NeckoProcessService.OK || bad) {
            String failure = client == null ? "" : client.failureType();
            complete(false, "Ошибка сервиса: " + result + ", " + state + ", exit=" + exit
                    + (failure.isEmpty() ? "" : ", exception=" + failure));
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (isolated != null && phase != Phase.CHECK) {
            if (client.processPid() != pid) { complete(false, "PID изменился в активной сессии"); return; }
            isolated.observe(state, exit, bad, ready && running, now);
            if ("failed".equals(isolated.state())) {
                complete(false, "Изолированный runtime: " + isolated.failureReason());
                return;
            }
        }
        switch (phase) {
            case CHECK:
                if (!"NEW".equals(state)) { complete(false, "Требуется новый процесс"); return; }
                pid = client.processPid();
                log("PID: " + pid);
                if (isolated != null && (pid <= 0 || (group == 9 && pid == priorLifecyclePid))) {
                    complete(false, "Новый выделенный процесс не подтверждён"); return;
                }
                if (group == 9) log("PASS: новый PID после завершённой сессии " + priorLifecyclePid);
                if (group == 11) {
                    if (pid <= 0 || pid == exitedFixturePid) { complete(false, "Новый PID не подтверждён"); return; }
                    log("PASS: восстановление в новом процессе после PID " + exitedFixturePid);
                }
                begun = now;
                deadline = now + 60_000;
                if (isolated != null) isolated.start(now);
                phase = Phase.START;
                if (isolated != null) ui.postDelayed(watchdog, 100);
                send(NeckoProcessService.START);
                break;
            case START:
            case WAIT_READY:
                if (group != 2 && isolated == null) {
                    if ("TERMINATED".equals(state)) {
                        complete(exit != null && exit == 0, "Код завершения: " + exit + (group == 1 ? "; " + describeJni(exit) : ""));
                    } else if (now >= deadline) complete(false, "Тайм-аут");
                    else { phase = Phase.WAIT_READY; ui.postDelayed(poll, 200); }
                } else if ("ACTIVE".equals(state) && ready && running) {
                    if (group == 9) {
                        if (stableSince == 0) {
                            stableSince = now;
                            log("PASS: повторный запуск, начало 15-секундной проверки");
                        }
                        stableSamples++;
                        if (now - stableSince < STABILITY_MS || stableSamples < 30) {
                            if (now >= deadline) { complete(false, "Недостаточно контрольных ответов"); return; }
                            phase = Phase.WAIT_READY;
                            ui.postDelayed(poll, 500);
                            return;
                        }
                        log("PASS: стабильная готовность " + (now - stableSince) + " мс; STATUS=" + stableSamples);
                    }
                    if (group == 10) {
                        // The fixture must actually hold its OS lock before
                        // the intentional process-loss scenario is armed.
                        try {
                            java.io.File root = getDir(ExitLeaseProbeService.WORKSPACE, Context.MODE_PRIVATE).getCanonicalFile();
                            try (ProfileLease unexpected = ProfileLease.acquire(root)) {
                                complete(false, "Тестовая блокировка ошибочно доступна до выхода");
                                return;
                            }
                        } catch (java.io.IOException ex) {
                            if (!"workspace already leased".equals(ex.getMessage())) {
                                complete(false, "Неожиданная ошибка проверки блокировки: " + ex.getMessage());
                                return;
                            }
                        } catch (RuntimeException ex) {
                            complete(false, "Ошибка проверки блокировки: " + ex.getClass().getSimpleName());
                            return;
                        }
                        log("PASS: другой процесс не может захватить занятую блокировку");
                    }
                    if (isolated != null && (!"runtime-ready".equals(isolated.state()) || !isolated.requestStop(now))) {
                        complete(false, "Изолированный runtime не готов к STOP");
                        return;
                    }
                    log("PASS: " + (group == 10 ? "OFFLINE FIXTURE READY" : isolated == null ? "PROFILE_READY + RUNNING" : "HOST RUNTIME_READY") + ", " + (now - begun) + " мс");
                    if (group == 10) fixtureExitArmed = true;
                    phase = Phase.STOP;
                    stopping = now;
                    deadline = now + 30_000;
                    send(NeckoProcessService.STOP);
                } else if ("TERMINATED".equals(state) || now >= deadline) {
                    complete(false, "Gecko не достиг RUNNING; exit=" + exit);
                } else { phase = Phase.WAIT_READY; ui.postDelayed(poll, 200); }
                break;
            case STOP:
                log("STOP принят");
                phase = Phase.WAIT_EXIT;
                ui.postDelayed(poll, 200);
                break;
            case WAIT_EXIT:
                if ("TERMINATED".equals(state)) {
                    complete(group != 10 && exit != null && exit == 0 && !running &&
                                    (isolated == null || (isolated.shutdownConfirmed() && "stopped".equals(isolated.state()))),
                            "Завершение Gecko: " + (now - stopping) + " мс; код " + exit);
                } else if (now >= deadline) complete(false, "Тайм-аут остановки");
                else ui.postDelayed(poll, 200);
                break;
            default:
                complete(false, "Неожиданная фаза: " + phase);
        }
    }

    private void disconnected(String reason) {
        if (phase == Phase.DONE || phase == Phase.BETWEEN || phase == Phase.EXIT_EVIDENCE) return;
        if (Build.VERSION.SDK_INT < 30 || pid <= 0 ||
            !("service_disconnected".equals(reason) || "binding_died".equals(reason) || "send_failed".equals(reason))) {
            complete(false, "Связь потеряна: " + reason); return;
        }
        if (isolated != null) isolated.disconnected();
        phase = Phase.EXIT_EVIDENCE;
        ui.removeCallbacks(poll);
        ui.removeCallbacks(watchdog);
        final int token = generation, targetPid = pid;
        final boolean expectedFixtureLoss = group == 10 && fixtureExitArmed && isolated != null
                && "failed".equals(isolated.state()) && !isolated.shutdownConfirmed();
        final String expected = getPackageName() + SUFFIX[group];
        final String probeDirectory = group == 3 ? "vetroff_xre_probe" :
                group == 4 ? "vetroff_extracted_probe" : group == 5 ? "vetroff_loopback_probe" : group == 6 ? "vetroff_batch_probe" : group == 7 ? "vetroff_failure_probe" : group == 8 || group == 9 ? "vetroff_lifecycle_probe" : null;
        final long since = wallStart;
        final ActivityManager manager = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
        new Thread(() -> {
            String detail = "нет записи Android exit";
            boolean verifiedFixtureExit = false;
            try {
                long until = SystemClock.elapsedRealtime() + 5000;
                while (manager != null && SystemClock.elapsedRealtime() < until) {
                    boolean found = false;
                    for (ApplicationExitInfo info : manager.getHistoricalProcessExitReasons(getPackageName(), targetPid, 8)) {
                        if (info.getPid() == targetPid && expected.equals(info.getProcessName()) && info.getTimestamp() >= since) {
                            detail = "reason=" + info.getReason() + ", status=" + info.getStatus() + ", " + info.getDescription();
                            verifiedFixtureExit = expectedFixtureLoss && info.getReason() == ApplicationExitInfo.REASON_EXIT_SELF
                                    && info.getStatus() == ExitLeaseProbeService.EXPECTED_EXIT;
                            found = true; break;
                        }
                    }
                    if (found) break;
                    Thread.sleep(250);
                }
            } catch (RuntimeException | InterruptedException ex) { detail = ex.getClass().getSimpleName(); }
            if (probeDirectory != null) {
                try {
                    java.io.File root = getDir(probeDirectory, Context.MODE_PRIVATE).getCanonicalFile();
                    java.io.File file = new java.io.File(root, "xpcshell-output-" + targetPid + ".txt");
                    if (file.equals(file.getCanonicalFile()) && file.isFile() &&
                            file.lastModified() >= since) {
                        String partial = XreProbeService.readOutput(file);
                        detail += "\nНативный журнал до сбоя:\n" + partial.trim();
                    } else detail += "\nНативный журнал текущего PID отсутствует";
                } catch (java.io.IOException | RuntimeException ex) {
                    detail += "\nОшибка чтения журнала: " + ex.getClass().getSimpleName();
                }
            }
            final String report = detail;
            final boolean confirmed = verifiedFixtureExit;
            ui.post(() -> {
                if (token == generation && phase == Phase.EXIT_EVIDENCE) {
                    if (confirmed) {
                        fixtureExitConfirmed = true;
                        exitedFixturePid = targetPid;
                        log("PASS: Binder потерян, состояние FAILED, штатный shutdown не подтверждён");
                        complete(true, "Подтверждён намеренный выход тестового процесса: " + report);
                    } else {
                        complete(false, "Binder: " + reason + "; " + report + "; завершение не подтверждено");
                    }
                }
            });
        }, "NeckoSuiteExitEvidence").start();
    }

    private static String describeJni(Integer code) {
        if (code == null) return "нет кода";
        switch (code) {
            case 0: return "все JNI-проверки выполнены";
            case 10: return "неверный процесс";
            case 11: return "загрузка mozglue";
            case 12: return "загрузка libxul";
            case 13: return "вызов JNI";
            case 14: return "незарегистрированный мост";
            case 15: return "регистрация";
            case 16: return "тайм-аут контроллера";
            case 17: return "параллельный запуск";
            case 18: return "STOP";
            case 19: return "отмена";
            case 20: return "нативный цикл";
            case 21: return "состояние после завершения";
            default: return "неизвестная ошибка";
        }
    }

    private void closeClient() {
        ++generation;
        ui.removeCallbacks(poll);
        ui.removeCallbacks(watchdog);
        if (client != null) { client.close(); client = null; }
    }

    private void skipGroup(String detail) {
        phase = Phase.BETWEEN;
        closeClient();
        skipped++;
        log("SKIP: " + NAMES[group] + "; " + detail);
        log("Блоки выполнены: " + (passed + failed + skipped) + "/" + NAMES.length
                + "; осталось: " + (NAMES.length - passed - failed - skipped));
        ui.post(next);
    }

    private void complete(boolean ok, String detail) {
        if (phase == Phase.DONE || phase == Phase.BETWEEN) return;
        readReport();
        phase = Phase.BETWEEN;
        closeClient();
        if (group == 8 && ok) priorLifecyclePid = pid;
        if (ok) passed++; else failed++;
        log((ok ? "PASS: " : "FAIL: ") + NAMES[group] + "; " + detail +
                " (" + (SystemClock.elapsedRealtime() - begun) + " мс)");
        log("Блоки выполнены: " + (passed + failed + skipped) + "/" + NAMES.length +
                "; осталось: " + (NAMES.length - passed - failed - skipped));
        ui.post(next);
    }

    private void finishSuite() {
        phase = Phase.DONE;
        closeClient();
        ui.removeCallbacks(next);
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        log("SKIP: производственный транспорт VetroffProxy и внешние сетевые проверки");
        log("\nИТОГ (блоки): PASS=" + passed + ", FAIL=" + failed +
                ", SKIP=" + (skipped + 1) + ", всего=" + (NAMES.length + 1));
        log("Для повторного теста принудительно остановите приложение.");
    }

    @Override protected void onStop() {
        if (phase != Phase.IDLE && phase != Phase.DONE) {
            ui.removeCallbacks(next);
            if (phase != Phase.BETWEEN && group >= 0 && group < NAMES.length) {
                log("FAIL: " + NAMES[group] + " — тест прерван");
                failed++;
            }
            for (int i = group + 1; i < NAMES.length; i++) {
                log("SKIP: " + NAMES[i] + " — тест прерван");
                skipped++;
            }
            finishSuite();
        }
        super.onStop();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("attempted", phase != Phase.IDLE);
        state.putString("report", output.getText().toString());
        super.onSaveInstanceState(state);
    }
}
