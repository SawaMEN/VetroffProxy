package com.vetroff.neckosmoke;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.view.WindowInsets;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import com.vetroff.necko.NeckoRuntimeHost;
import com.vetroff.necko.NeckoLoopbackSmoke;
import com.vetroff.necko.NeckoStreamSmoke;
import org.mozilla.gecko.util.GeckoBundle;
import org.mozilla.geckoview.GeckoResult;

/** Experimental local diagnostic, not a VPN client. */
public final class SmokeActivity extends Activity {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final NeckoRuntimeHost HOST = new NeckoRuntimeHost();
    private static boolean busy;
    private static String result = "Not tested";
    private static String streamResult = "Not tested";
    private static String moduleResult = BuildConfig.MODULE_EXPECTED ? "Not tested" : "Legacy AAR";
    private TextView status;
    private Button start;
    private Button test;
    private Button stop;
    private Button stream;
    private Button module;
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
        layout.setOnApplyWindowInsetsListener((view, windowInsets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = windowInsets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                view.setPadding(inset + bars.left, inset + bars.top,
                        inset + bars.right, inset + bars.bottom);
            } else {
                view.setPadding(inset + windowInsets.getSystemWindowInsetLeft(),
                        inset + windowInsets.getSystemWindowInsetTop(),
                        inset + windowInsets.getSystemWindowInsetRight(),
                        inset + windowInsets.getSystemWindowInsetBottom());
            }
            return windowInsets;
        });
        TextView heading = new TextView(this);
        heading.setText("Vetroff Necko / ARM64 diagnostic");
        heading.setTextSize(21);
        layout.addView(heading);
        TextView note = new TextView(this);
        note.setText("Disable active VPNs before testing. Local diagnostic tests only. "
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
        stream = new Button(this);
        stream.setText("Run local 16 MiB stream");
        stream.setOnClickListener(v -> runStream());
        layout.addView(stream);
        module = new Button(this);
        module.setText("Check embedded module");
        module.setOnClickListener(v -> runModuleCheck());
        layout.addView(module);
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
        layout.requestApplyInsets();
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

    private void runStream() {
        if (busy) {
            return;
        }
        try {
            NeckoStreamSmoke smoke = HOST.newStreamSmoke();
            busy = true;
            streamResult = "Running";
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
                    streamResult = completed;
                });
            }, "necko-stream-worker").start();
        } catch (RuntimeException | LinkageError failure) {
            busy = false;
            streamResult = "Diagnostic unavailable";
        }
        render();
    }

    private void runModuleCheck() {
        if (busy || !BuildConfig.MODULE_EXPECTED) {
            return;
        }
        try {
            GeckoResult<GeckoBundle> pending = HOST.queryModuleInfo();
            busy = true;
            moduleResult = "Checking";
            new Thread(() -> {
                String outcome;
                try {
                    GeckoBundle response = pending.poll(5000);
                    outcome = response != null
                            && response.getInt("schema", -1) == 1
                            && "VetroffRuntime".equals(response.getString("module"))
                            && !response.getBoolean("vpnTransportAvailable", true)
                            ? "module-ok / schema 1" : "module-incompatible";
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    outcome = "module-interrupted";
                } catch (VirtualMachineError | ThreadDeath fatal) {
                    throw fatal;
                } catch (Throwable failure) {
                    outcome = "module-query-failed";
                }
                final String completed = outcome;
                MAIN.post(() -> {
                    busy = false;
                    moduleResult = completed;
                });
            }, "necko-module-check").start();
        } catch (RuntimeException | LinkageError failure) {
            busy = false;
            moduleResult = "module-query-unavailable";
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
                + "\nStream: " + streamResult + "\nModule: " + moduleResult
                + "\nVPN transport: unavailable");
        start.setEnabled(state.equals("idle") && !busy);
        test.setEnabled(state.equals("runtime-ready") && !busy);
        stream.setEnabled(state.equals("runtime-ready") && !busy);
        module.setEnabled(BuildConfig.MODULE_EXPECTED && state.equals("runtime-ready") && !busy);
        stop.setEnabled(!busy && (state.equals("starting")
                || state.equals("runtime-ready") || state.equals("failed")));
    }
}
