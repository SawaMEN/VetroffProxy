package org.vetroff.necko.bootstrap;

import android.app.Activity;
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
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Local lifecycle diagnostic only. No proxy or network probe. */
public final class GeckoDiagnosticActivity extends Activity
        implements NeckoProcessClient.Listener {
    private enum Phase { IDLE, BIND, CHECK, START, WAIT_READY, STOP, WAIT_EXIT, EXIT_EVIDENCE, DONE }
    private final Handler ui = new Handler(Looper.getMainLooper());
    private NeckoProcessClient client;
    private Phase phase = Phase.IDLE;
    private TextView output;
    private Button start;
    private long started;
    private long deadline;
    private long stopping;
    private long beganWall;
    private int servicePid;
    private final Runnable poll = () -> send(NeckoProcessService.STATUS);

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        setTitle("Vetroff — диагностика Gecko");
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * getResources().getDisplayMetrics().density);
        layout.setPadding(padding, padding, padding, padding);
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
        } else {
            scroll.setFitsSystemWindows(true);
        }
        TextView title = new TextView(this);
        title.setText("Проверка запуска и остановки Gecko");
        title.setTextSize(20);
        title.setPadding(0, 0, 0, padding / 2);
        layout.addView(title);
        start = new Button(this);
        start.setText("Запустить тест");
        start.setOnClickListener(v -> begin());
        layout.addView(start);
        Button copy = new Button(this);
        copy.setText("Копировать результат");
        copy.setOnClickListener(v -> {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (clipboard != null) {
                clipboard.setPrimaryClip(ClipData.newPlainText("Gecko lifecycle", output.getText()));
            }
        });
        layout.addView(copy);
        output = new TextView(this);
        output.setTextIsSelectable(true);
        output.setText("Necko Diagnostic 0.5\nAndroid " + Build.VERSION.RELEASE
                + " (API " + Build.VERSION.SDK_INT + ")\n"
                + "Режим: полное завершение (fastShutdownStage=0).\n"
                + "Нажмите «Запустить тест».\nТест не выполняет сетевых запросов.\n");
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

    private void log(String message) { output.append(message + "\n"); }

    private void begin() {
        if (phase != Phase.IDLE) return;
        start.setEnabled(false);
        phase = Phase.BIND;
        beganWall = System.currentTimeMillis();
        log("Подключение к выделенному процессу...");
        client = new NeckoProcessClient(this, OfficialGeckoService.class, 10_000, this);
        client.bind();
    }

    @Override public void onConnected() {
        if (phase != Phase.BIND) return;
        phase = Phase.CHECK;
        send(NeckoProcessService.STATUS);
    }

    private void send(int command) {
        if (phase == Phase.DONE || client == null) return;
        if (client.send(command) == 0 && phase != Phase.DONE && phase != Phase.EXIT_EVIDENCE) {
            end(false, "Команда не отправлена");
        }
    }

    @Override public void onReply(int id, int result, String state,
                                 Integer exitCode, boolean failed) {
        end(false, "Диагностические данные отсутствуют");
    }

    @Override public void onReplyWithDiagnostics(int id, int result, String state,
            Integer exitCode, boolean failed, boolean profileReady, boolean geckoRunning) {
        if (phase == Phase.DONE) return;
        if (result != NeckoProcessService.OK || failed) {
            end(false, "Ошибка движка: код " + result + ", состояние " + state);
            return;
        }
        long now = SystemClock.elapsedRealtime();
        switch (phase) {
            case CHECK:
                if (!"NEW".equals(state)) { end(false, "Требуется новый процесс"); return; }
                servicePid = client.processPid();
                log("PID Gecko: " + servicePid);
                phase = Phase.START;
                started = now;
                deadline = now + 60_000;
                log("Запуск Gecko...");
                send(NeckoProcessService.START);
                break;
            case START:
                phase = Phase.WAIT_READY;
                schedulePoll();
                break;
            case WAIT_READY:
                if ("ACTIVE".equals(state) && profileReady && geckoRunning) {
                    log("PROFILE_READY + RUNNING: " + (now - started) + " мс");
                    phase = Phase.STOP;
                    stopping = now;
                    deadline = now + 30_000;
                    log("Остановка Gecko...");
                    send(NeckoProcessService.STOP);
                } else if ("TERMINATED".equals(state) || now >= deadline) {
                    end(false, "Gecko не достиг RUNNING");
                } else schedulePoll();
                break;
            case STOP:
                log("Команда STOP принята");
                phase = Phase.WAIT_EXIT;
                schedulePoll();
                break;
            case WAIT_EXIT:
                if ("TERMINATED".equals(state)) {
                    boolean clean = exitCode != null && exitCode == 0 && !geckoRunning;
                    log("Завершение: " + (now - stopping) + " мс, код " + exitCode);
                    end(clean, clean ? "Запуск и остановка подтверждены" : "Некорректное завершение");
                } else if (now >= deadline) end(false, "Тайм-аут остановки");
                else schedulePoll();
                break;
            default:
                end(false, "Неожиданное состояние теста");
        }
    }

    private void schedulePoll() { ui.postDelayed(poll, 200); }

    @Override public void onDisconnected(String reason) {
        if (phase == Phase.DONE || phase == Phase.EXIT_EVIDENCE) return;
        boolean stoppingNow = phase == Phase.STOP || phase == Phase.WAIT_EXIT;
        if (Build.VERSION.SDK_INT < 30 || servicePid <= 0 ||
                !("service_disconnected".equals(reason) || "binding_died".equals(reason)
                  || "send_failed".equals(reason))) {
            end(false, "Связь потеряна: " + reason);
            return;
        }
        phase = Phase.EXIT_EVIDENCE;
        ui.removeCallbacks(poll);
        log("Binder отключён: " + reason);
        log("Проверка причины завершения процесса...");
        final int pid = servicePid;
        final long since = beganWall;
        final String expected = getPackageName() + ":vetroff_necko";
        final ActivityManager manager = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
        new Thread(() -> {
            String report = "Android не предоставил запись о завершении";
            boolean zeroExit = false;
            try {
                long until = SystemClock.elapsedRealtime() + 10_000;
                while (manager != null && SystemClock.elapsedRealtime() < until) {
                    ApplicationExitInfo match = null;
                    for (ApplicationExitInfo info : manager.getHistoricalProcessExitReasons(
                            getPackageName(), pid, 8)) {
                        if (info.getPid() == pid && expected.equals(info.getProcessName())
                                && info.getTimestamp() >= since) {
                            match = info;
                            break;
                        }
                    }
                    if (match != null) {
                        report = "Android exit: pid=" + match.getPid()
                                + ", reason=" + match.getReason()
                                + ", status=" + match.getStatus()
                                + ", description=" + match.getDescription();
                        zeroExit = match.getReason() == ApplicationExitInfo.REASON_EXIT_SELF
                                && match.getStatus() == 0;
                        break;
                    }
                    Thread.sleep(250);
                }
            } catch (RuntimeException | InterruptedException ex) {
                report = "Ошибка получения причины: " + ex.getClass().getSimpleName();
            }
            final String details = report;
            final boolean normalExit = zeroExit;
            ui.post(() -> {
                if (phase != Phase.EXIT_EVIDENCE) return;
                log(details);
                if (stoppingNow && normalExit) {
                    finishReport("INCONCLUSIVE: процесс завершился с кодом 0; "
                            + "подтверждение завершения Gecko не получено");
                } else {
                    end(false, "Завершение Gecko не подтверждено");
                }
            });
        }, "GeckoExitEvidence").start();
    }

    private void end(boolean passed, String reason) {
        finishReport((passed ? "PASS: " : "FAIL: ") + reason);
    }

    private void finishReport(String report) {
        if (phase == Phase.DONE) return;
        phase = Phase.DONE;
        ui.removeCallbacks(poll);
        if (client != null) { client.close(); client = null; }
        log(report);
        log("Для повторного теста принудительно остановите приложение.");
    }

    @Override protected void onStop() {
        if (phase != Phase.IDLE && phase != Phase.DONE) end(false, "Тест прерван");
        super.onStop();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("attempted", phase != Phase.IDLE);
        state.putString("report", output.getText().toString());
        super.onSaveInstanceState(state);
    }
}
