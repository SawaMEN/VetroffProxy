package com.vetroff.neckosmoke;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import com.vetroff.necko.NeckoRuntimeHost;
import com.vetroff.necko.NeckoLoopbackSmoke;

/** Experimental local diagnostic, not a VPN client. */
public final class SmokeActivity extends Activity {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final NeckoRuntimeHost HOST = new NeckoRuntimeHost();
    private static boolean busy;
    private static String result = "Not tested";
    private TextView status;
    private Button start;
    private Button test;
    private Button stop;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            render();
            MAIN.postDelayed(this, 250);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int inset = (int) (20 * getResources().getDisplayMetrics().density);
        layout.setPadding(inset, inset, inset, inset);
        TextView heading = new TextView(this);
        heading.setText("Vetroff Necko / ARM64 diagnostic");
        heading.setTextSize(21);
        layout.addView(heading);
        TextView note = new TextView(this);
        note.setText("Disable active VPNs before testing. Local binary echo only. "
                + "No VPN transport is available.");
        layout.addView(note);
        status = new TextView(this);
        layout.addView(status);
        start = new Button(this);
        start.setText("Start Gecko");
        start.setOnClickListener(v -> {
            try {
                HOST.start(getApplicationContext());
            } catch (RuntimeException | LinkageError failure) {
                result = "Runtime start failed";
            }
            render();
        });
        layout.addView(start);
        test = new Button(this);
        test.setText("Run local binary echo");
        test.setOnClickListener(v -> runDiagnostic());
        layout.addView(test);
        stop = new Button(this);
        stop.setText("Stop Gecko");
        stop.setOnClickListener(v -> {
            try {
                HOST.stop();
            } catch (RuntimeException | LinkageError failure) {
                result = "Runtime stop failed";
            }
            render();
        });
        layout.addView(stop);
        setContentView(layout);
        render();
    }

    @Override protected void onStart() {
        super.onStart();
        MAIN.post(refresh);
    }

    @Override protected void onStop() {
        MAIN.removeCallbacks(refresh);
        super.onStop();
    }

    private void runDiagnostic() {
        if (busy) {
            return;
        }
        try {
            NeckoLoopbackSmoke smoke = HOST.newLoopbackSmoke();
            busy = true;
            result = "Running";
            new Thread(() -> {
                String outcome;
                try {
                    outcome = smoke.run();
                } catch (RuntimeException | LinkageError failure) {
                    outcome = "Diagnostic failed";
                }
                final String completed = outcome;
                MAIN.post(() -> {
                    busy = false;
                    result = completed;
                });
            }, "necko-smoke-worker").start();
        } catch (RuntimeException | LinkageError failure) {
            busy = false;
            result = "Diagnostic unavailable";
        }
        render();
    }

    private void render() {
        String state;
        try {
            state = HOST.state();
        } catch (RuntimeException | LinkageError failure) {
            state = "failed";
        }
        status.setText("Runtime: " + state + "\nBinary echo: " + result
                + "\nVPN transport: unavailable");
        start.setEnabled(state.equals("idle") && !busy);
        test.setEnabled(state.equals("runtime-ready") && !busy);
        stop.setEnabled(!busy && (state.equals("starting")
                || state.equals("runtime-ready") || state.equals("failed")));
    }
}
