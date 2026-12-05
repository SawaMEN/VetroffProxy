package com.vetroff.neckosmoke;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Launcher and result display intentionally outside the one-shot Gecko process. */
public final class IntegrationSupervisorActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView status;
    private String report = "";
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            report = IntegrationReport.read(IntegrationSupervisorActivity.this);
            status.setText(report);
            handler.postDelayed(this, 1000);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(24, 48, 24, 24);
        TextView heading = new TextView(this);
        heading.setText("Vetroff Integration 0.10\nHTTPS and local lifecycle diagnostic; no VPN routing.");
        form.addView(heading);
        Button run = new Button(this);
        run.setText("Open integration test");
        run.setOnClickListener(v -> startActivity(new Intent(this, IntegrationSmokeActivity.class)));
        form.addView(run);
        Button copy = new Button(this);
        copy.setText("Copy safe diagnostic report");
        copy.setOnClickListener(v -> {
            ClipboardManager manager = getSystemService(ClipboardManager.class);
            if (manager != null) manager.setPrimaryClip(ClipData.newPlainText("Integration diagnostic", report));
        });
        form.addView(copy);
        status = new TextView(this);
        form.addView(status);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(form);
        setContentView(scroll);
    }

    @Override protected void onStart() {
        super.onStart();
        handler.post(refresh);
    }

    @Override protected void onStop() {
        handler.removeCallbacks(refresh);
        super.onStop();
    }
}
