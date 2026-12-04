package com.vetroff.neckosmoke;

import android.app.Activity;
import android.app.AlertDialog;
import android.widget.EditText;
import android.widget.Spinner;
import android.widget.ArrayAdapter;
import android.widget.ScrollView;
import android.text.InputType;
import android.view.WindowManager;
import com.vetroff.necko.NeckoTransportConfig;
import com.vetroff.necko.NeckoTcpProbe;
import com.vetroff.necko.NeckoUdpProbe;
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
    private static String tcpResult = "Not tested";
    private static boolean transportUsed;
    private TextView status;
    private Button start;
    private Button test;
    private Button stop;
    private Button stream;
    private Button module;
    private Button tcp;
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
        note.setText("Disable active VPNs before testing. Local tests and optional server TCP/UDP diagnostics. "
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
        tcp = new Button(this);
        tcp.setText("Test server TCP / UDP");
        tcp.setOnClickListener(v -> showServerDialog());
        layout.addView(tcp);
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
        ScrollView scroll = new ScrollView(this);
        scroll.addView(layout);
        setContentView(scroll);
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

    private EditText field(LinearLayout form, String hint, int inputType) {
        EditText edit = new EditText(this);
        edit.setHint(hint);
        edit.setInputType(inputType);
        edit.setSingleLine(true);
        edit.setSaveEnabled(false);
        edit.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        form.addView(edit);
        return edit;
    }

    private void showServerDialog() {
        if (busy || transportUsed || !BuildConfig.TRANSPORT_EXPECTED) return;
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        EditText host = field(form, "Vetroff server hostname", InputType.TYPE_CLASS_TEXT);
        EditText port = field(form, "Server port", InputType.TYPE_CLASS_NUMBER);
        port.setText("443");
        EditText user = field(form, "Proxy username", InputType.TYPE_CLASS_TEXT);
        EditText pass = field(form, "Proxy password",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText target = field(form, "HTTPS test hostname", InputType.TYPE_CLASS_TEXT);
        EditText udpHost = field(form, "UDP echo IPv4 (optional)", InputType.TYPE_CLASS_TEXT);
        EditText udpPort = field(form, "UDP echo port (optional)", InputType.TYPE_CLASS_NUMBER);
        Spinner mode = new Spinner(this);
        mode.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item,
                new String[]{"h2-connect", "h3-connect"}));
        form.addView(mode);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Server diagnostic")
                .setMessage("Use your own server. Disable VPN. No settings are saved.")
                .setView(form).setNegativeButton("Cancel", null)
                .setPositiveButton("Test", (d, which) -> {
                    try {
                        String destination = target.getText().toString().trim();
                        if (!NeckoTcpProbe.validTarget(destination)) {
                            throw new IllegalArgumentException("Invalid target");
                        }
                        NeckoTransportConfig config = new NeckoTransportConfig(
                                host.getText().toString().trim(), Integer.parseInt(port.getText().toString()),
                                user.getText().toString(), pass.getText().toString(),
                                mode.getSelectedItem().toString(), 16);
                        String echoAddress = udpHost.getText().toString().trim();
                        String echoPort = udpPort.getText().toString().trim();
                        int echo = echoPort.isEmpty() ? 0 : Integer.parseInt(echoPort);
                        if ((!echoAddress.isEmpty() || !echoPort.isEmpty())
                                && !NeckoUdpProbe.validTarget(echoAddress, echo)) {
                            throw new IllegalArgumentException("Invalid UDP echo endpoint");
                        }
                        pass.getText().clear();
                        runTcp(config, destination, echoAddress, echo);
                    } catch (RuntimeException | LinkageError failure) {
                        tcpResult = "Invalid configuration or active VPN";
                        render();
                    }
                }).create();
        dialog.setOnDismissListener(d -> {
            pass.getText().clear();
            user.getText().clear();
        });
        if (dialog.getWindow() != null) {
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        dialog.show();
    }

    private void runTcp(NeckoTransportConfig config, String destination, String echoAddress, int echoPort) {
        GeckoResult<GeckoBundle> pending = HOST.startTransport(config);
        transportUsed = true;
        busy = true;
        tcpResult = "Checking listener";
        render();
        new Thread(() -> {
            String outcome;
            try {
                GeckoBundle reply = pending.poll(15000);
                int port = reply == null ? 0 : reply.getInt("port", 0);
                if (reply == null || reply.getInt("schema", -1) != 1
                        || !"listener-ready".equals(reply.getString("state"))
                        || reply.getBoolean("vpnTransportAvailable", true)
                        || port < 1 || port > 65535) {
                    outcome = "listener-unavailable";
                } else {
                    outcome = NeckoTcpProbe.run(port, config.ipcToken(), destination);
                    if (echoPort != 0) {
                        outcome += " / " + NeckoUdpProbe.run(port, config.ipcToken(), echoAddress, echoPort);
                    }
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                outcome = "transport-interrupted";
            } catch (VirtualMachineError | ThreadDeath fatal) {
                throw fatal;
            } catch (Throwable failure) {
                outcome = "transport-start-failed";
            }
            String completed = outcome;
            MAIN.post(() -> finishTcp(completed));
        }, "necko-tcp-probe").start();
    }

    private void finishTcp(String completed) {
        tcpResult = completed + " / closing listener";
        try {
            GeckoResult<GeckoBundle> pending = HOST.stopTransport();
            new Thread(() -> {
                boolean stopped = false;
                try {
                    GeckoBundle reply = pending.poll(5000);
                    stopped = reply != null && reply.getInt("schema", -1) == 1
                            && "stopped".equals(reply.getString("state"));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                } catch (VirtualMachineError | ThreadDeath fatal) {
                    throw fatal;
                } catch (Throwable ignored) {
                    // Ambiguous shutdown is terminal for this dedicated runtime.
                }
                boolean confirmed = stopped;
                MAIN.post(() -> {
                    if (confirmed) {
                        tcpResult = completed + " / listener-stopped";
                        busy = false;
                    } else {
                        stopAfterAmbiguousTransport(completed);
                    }
                });
            }, "necko-listener-stop").start();
        } catch (RuntimeException | LinkageError failure) {
            stopAfterAmbiguousTransport(completed);
        }
    }

    private void stopAfterAmbiguousTransport(String completed) {
        tcpResult = completed + " / listener-stop-unconfirmed";
        try {
            HOST.stop();
        } catch (RuntimeException | LinkageError failure) {
            tcpResult += " / shutdown-failed";
        }
        busy = false;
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
                + "\nTCP / TLS: " + tcpResult + "\nVPN transport: unavailable");
        start.setEnabled(state.equals("idle") && !busy);
        test.setEnabled(state.equals("runtime-ready") && !busy && !transportUsed);
        stream.setEnabled(state.equals("runtime-ready") && !busy && !transportUsed);
        module.setEnabled(BuildConfig.MODULE_EXPECTED && state.equals("runtime-ready") && !busy && !transportUsed);
        tcp.setEnabled(BuildConfig.TRANSPORT_EXPECTED && state.equals("runtime-ready") && !busy && !transportUsed);
        stop.setEnabled(!busy && (state.equals("starting")
                || state.equals("runtime-ready") || state.equals("failed")));
    }
}
