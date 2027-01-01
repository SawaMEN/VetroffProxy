package com.vetroff.vpnsmoke;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.ResultReceiver;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import com.vetroff.androidsdk.Androidsdk;
import org.json.JSONArray;
import org.json.JSONException;

/** Runs only on a user gesture and after Android grants VPN consent. */
public final class Check extends Activity {
    private Button start;
    private TextView progress;
    private CongestionPicker tcp, quic;
    private final ResultReceiver events = new ResultReceiver(new Handler()) {
        @Override protected void onReceiveResult(int code, Bundle data) {
            if (isDestroyed()) return;
            progress.append(data.getString("line", "") + "\n");
            if (code != 0) setReady(true);
        }
    };

    private TextView label(String text, int sp, int color) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextSize(sp);
        v.setTextColor(color);
        v.setLineSpacing(3, 1.15f);
        return v;
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView root = new ScrollView(this);
        root.setBackgroundColor(Color.rgb(244, 248, 252));
        int gap = Math.round(20 * getResources().getDisplayMetrics().density);
        LinearLayout body = new LinearLayout(this);
        body.setPadding(gap, gap * 2, gap, gap);
        body.setOrientation(LinearLayout.VERTICAL);
        body.addView(label("VetrOFF   /   Android ARM64", 15, 0xff006857));
        TextView title = label("Проверка VPN", 29, 0xff152638);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(0, gap / 2, 0, gap);
        body.addView(title);
        body.addView(label("Семь транспортов, TUN и защита сокетов. Проверка использует собственный тестовый адрес и локальные порты телефона.", 16, 0xff354b62));
        JSONArray catalog;
        try {
            catalog = new JSONArray(Androidsdk.congestionProfilesJSON("ru"));
        } catch (JSONException | LinkageError e) {
            catalog = new JSONArray();
        }
        tcp = new CongestionPicker(this, catalog, "tcp");
        quic = new CongestionPicker(this, catalog, "quic");
        TextView settings = label("Управление перегрузкой", 18, 0xff152638);
        settings.setTypeface(Typeface.DEFAULT_BOLD);
        settings.setPadding(0, gap, 0, gap / 4);
        body.addView(settings);
        for (CongestionPicker picker : new CongestionPicker[]{tcp, quic}) {
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
            params.topMargin = gap / 3;
            body.addView(picker, params);
        }
        TextView hint = label("Профили применятся при следующей проверке. Тест проверяет запуск соединений и не измеряет скорость.", 14, 0xff475e73);
        hint.setPadding(0, gap / 2, 0, 0);
        body.addView(hint);
        TextView warning = label("Запуск заменит текущий VPN. После проверки его потребуется включить заново. Рабочие ключи и подписка не нужны.", 16, 0xff943e14);
        warning.setPadding(0, gap, 0, gap);
        body.addView(warning);
        start = new Button(this);
        start.setText("Запустить проверку");
        start.setAllCaps(false);
        start.setBackgroundColor(0xff006857);
        start.setTextColor(Color.WHITE);
        body.addView(start);
        progress = label("", 15, 0xff152638);
        progress.setPadding(0, gap, 0, 0);
        progress.setTypeface(Typeface.MONOSPACE);
        progress.setTextIsSelectable(true);
        body.addView(progress);
        root.addView(body);
        setContentView(root);
        start.setOnClickListener(v -> {
            progress.setText("");
            setReady(false);
            try {
                Intent request = VpnService.prepare(this);
                if (request == null) runCheck();
                else startActivityForResult(request, 1);
            } catch (RuntimeException e) {
                progress.setText("Android не разрешил запуск VPN.");
                setReady(true);
            }
        });
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1 && result == RESULT_OK) runCheck();
        else {
            progress.setText("Проверка отменена.");
            setReady(true);
        }
    }

    private void setReady(boolean ready) {
        start.setEnabled(ready);
        tcp.setEnabled(ready && tcp.hasChoices());
        quic.setEnabled(ready && quic.hasChoices());
    }

    private void runCheck() {
        Intent probe = new Intent(this, Probe.class).putExtra("events", events)
                .putExtra("tcp", tcp.selection()).putExtra("quic", quic.selection());
        if (android.os.Build.VERSION.SDK_INT >= 26) startForegroundService(probe);
        else startService(probe);
    }
}
