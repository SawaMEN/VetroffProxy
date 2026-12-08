package org.vetroff.necko.bootstrap;

import android.app.Activity;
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

/** Independent one-attempt diagnostic. No GeckoRuntime or network request. */
public final class JniProbeActivity extends Activity implements NeckoProcessClient.Listener {
    private enum Phase { IDLE, BIND, CHECK, START, WAIT, DONE }
    private Phase phase = Phase.IDLE;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private NeckoProcessClient client;
    private TextView output;
    private Button start;
    private long begun, deadline;
    private final Runnable poll = () -> send(NeckoProcessService.STATUS);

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
        title.setText("Проверка загрузки libxul и JNI");
        title.setTextSize(20);
        layout.addView(title);
        start = new Button(this);
        start.setText("Запустить тест");
        start.setOnClickListener(v -> begin());
        layout.addView(start);
        Button copy = new Button(this);
        copy.setText("Копировать результат");
        copy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("JNI probe", output.getText()));
        });
        layout.addView(copy);
        output = new TextView(this);
        output.setTextIsSelectable(true);
        output.setText("Necko JNI Probe 0.1\nAndroid " + Build.VERSION.RELEASE
            + " (API " + Build.VERSION.SDK_INT + ")\nБез запуска XRE и без сети.\n");
        layout.addView(output);
        setContentView(scroll);
        scroll.requestApplyInsets();
        if (state != null && state.getBoolean("attempted")) {
            phase = Phase.DONE;
            start.setEnabled(false);
            output.setText(state.getString("report", "Сессия прервана."));
        }
    }

    private void log(String s) { output.append(s + "\n"); }

    private void begin() {
        if (phase != Phase.IDLE) return;
        phase = Phase.BIND;
        start.setEnabled(false);
        log("Подключение к выделенному процессу...");
        client = new NeckoProcessClient(this, JniProbeService.class, 10_000, this);
        client.bind();
    }

    @Override public void onConnected() {
        if (phase != Phase.BIND) return;
        phase = Phase.CHECK;
        send(NeckoProcessService.STATUS);
    }

    private void send(int cmd) {
        if (phase == Phase.DONE || client == null) return;
        if (client.send(cmd) == 0 && phase != Phase.DONE) end(false, "Команда не отправлена");
    }

    @Override public void onReply(int id, int result, String state, Integer exit, boolean failed) {
        if (phase == Phase.DONE) return;
        if (result != NeckoProcessService.OK || failed) {
            end(false, "Ошибка сервиса: " + result + ", " + state);
            return;
        }
        switch (phase) {
            case CHECK:
                if (!"NEW".equals(state)) { end(false, "Требуется новый процесс"); return; }
                log("PID: " + client.processPid());
                log("Загрузка mozglue и libxul, проверка JNI...");
                phase = Phase.START;
                begun = SystemClock.elapsedRealtime();
                deadline = begun + 60_000;
                send(NeckoProcessService.START);
                break;
            case START:
            case WAIT:
                if ("TERMINATED".equals(state)) {
                    log("Время: " + (SystemClock.elapsedRealtime() - begun) + " мс; код: " + exit);
                    if (exit != null && exit == 0) {
                        end(true, "libxul загружена; JNI run=-1000, stop=false, repeat run=-1000");
                    } else end(false, describe(exit));
                } else if (SystemClock.elapsedRealtime() >= deadline) {
                    end(false, "Тайм-аут загрузки");
                } else {
                    phase = Phase.WAIT;
                    ui.postDelayed(poll, 200);
                }
                break;
            default:
                end(false, "Неожиданное состояние");
        }
    }

    private static String describe(Integer code) {
        if (code == null) return "Нет кода завершения";
        switch (code) {
            case 10: return "Неверный процесс";
            case 11: return "Ошибка загрузки mozglue";
            case 12: return "Ошибка загрузки libxul";
            case 13: return "Ошибка вызова JNI";
            case 14: return "Неожиданный результат незарегистрированного моста";
            case 19: return "Тест отменён";
            default: return "Неизвестный код " + code;
        }
    }

    @Override public void onDisconnected(String reason) {
        end(false, "Связь потеряна: " + reason);
    }

    private void end(boolean passed, String reason) {
        if (phase == Phase.DONE) return;
        phase = Phase.DONE;
        ui.removeCallbacks(poll);
        if (client != null) { client.close(); client = null; }
        log((passed ? "PASS: " : "FAIL: ") + reason);
        if (!passed) log("Подробности загрузчика: adb logcat -s NeckoJniProbe");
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
