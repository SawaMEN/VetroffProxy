package com.vetroff.neckosmoke;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Process;
import android.util.Log;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import com.vetroff.necko.NeckoTransportConfig;
import com.vetroff.necko.NeckoTcpProbe;
import com.vetroff.necko.integration.ExperimentalNeckoSession;
import com.vetroff.necko.integration.NeckoProfileImport;
import java.io.FileDescriptor;

/** Local lifecycle and optional verified HTTPS diagnostic; no VPN routes. */
public final class IntegrationSmokeActivity extends Activity {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile ExperimentalNeckoSession session;
    private static volatile String outcome = "idle";
    private static boolean used;
    private static long began;
    private static volatile String report = "No saved test";
    private static boolean busy;
    private TextView status;
    private Button start;
    private Button cancel;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            render();
            MAIN.postDelayed(this, 250);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (!used) {
            report = IntegrationReport.read(this);
        }
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(24, 48, 24, 24);
        status = new TextView(this);
        form.addView(status);
        EditText link = field(form, "vetroff:// link (optional)",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText host = field(form, "Your Vetroff server (manual legacy test)", InputType.TYPE_CLASS_TEXT);
        EditText port = field(form, "Port", InputType.TYPE_CLASS_NUMBER);
        port.setText("443");
        EditText user = field(form, "Username", InputType.TYPE_CLASS_TEXT);
        EditText pass = field(form, "Password", InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Spinner mode = new Spinner(this);
        mode.setAdapter(new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_dropdown_item,
                new String[] {"h2-connect", "h3-connect"}));
        form.addView(mode);
        CheckBox remote = new CheckBox(this);
        remote.setText("Verify remote HTTPS through Necko (requires imported link)");
        remote.setChecked(true);
        form.addView(remote);
        EditText target = field(form, "HTTPS test hostname", InputType.TYPE_CLASS_TEXT);
        target.setText("example.com");
        start = new Button(this);
        start.setText("Run integration test");
        start.setOnClickListener(v -> {
            if (used || busy) return;
            try {
                // An entered link always takes precedence. An invalid link
                // must never fall back to the legacy manual test.
                NeckoTransportConfig cfg = link.length() != 0
                        ? NeckoProfileImport.decode(link.getText().toString().trim(), 16)
                        : new NeckoTransportConfig(
                        host.getText().toString().trim(),
                        Integer.parseInt(port.getText().toString()),
                        user.getText().toString(), pass.getText().toString(),
                        mode.getSelectedItem().toString(), 16);
                String probeTarget = remote.isChecked()
                        ? target.getText().toString().trim() : null;
                if (probeTarget != null && (cfg.transportSchema() != 2
                        || !NeckoTcpProbe.validTarget(probeTarget))) {
                    outcome = "invalid-remote-probe-configuration";
                    return;
                }
                runTest(cfg, probeTarget);
            } catch (RuntimeException | LinkageError failure) {
                outcome = "invalid-config-or-initialization";
            } finally {
                link.getText().clear();
                pass.getText().clear();
                user.getText().clear();
                render();
            }
        });
        form.addView(start);
        cancel = new Button(this);
        cancel.setText("Cancel / stop");
        cancel.setOnClickListener(v -> {
            ExperimentalNeckoSession active = session;
            if (active != null) active.requestStop();
        });
        form.addView(cancel);
        Button copy = new Button(this);
        copy.setText("Copy safe diagnostic report");
        copy.setOnClickListener(v -> {
            ClipboardManager clipboard = getSystemService(ClipboardManager.class);
            if (clipboard != null) {
                clipboard.setPrimaryClip(ClipData.newPlainText("Integration diagnostic", report));
            }
        });
        form.addView(copy);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(form);
        setContentView(scroll);
        render();
    }

    private EditText field(LinearLayout form, String hint, int type) {
        EditText edit = new EditText(this);
        edit.setHint(hint);
        edit.setInputType(type);
        edit.setSingleLine(true);
        edit.setSaveEnabled(false);
        edit.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        form.addView(edit);
        return edit;
    }

    /** Only fixed labels are persisted; never input fields or exceptions. */
    private static synchronized void checkpoint(Context context, String label) {
        report += "\n" + label;
        if (report.length() > 4096) report = report.substring(report.length() - 4096);
        try {
            IntegrationReport.write(context, Process.myPid(), began, report);
        } catch (java.io.IOException failure) {
            Log.w("VetroffIntegration", "Checkpoint publication failed");
        }
        Log.i("VetroffIntegration", label);
    }

    private void runTest(NeckoTransportConfig config, String probeTarget) {
        // The peer remains open until the native stack and its duplicate
        // descriptor have been stopped. No packets are sent to it.
        final Context app = getApplicationContext();
        report = "Integration 0.10";
        began = System.currentTimeMillis();
        checkpoint(app, "transport-schema:" + config.transportSchema());
        checkpoint(app, probeTarget == null ? "probe-mode:local" : "probe-mode:remote-https");
        checkpoint(app, "creating-controller");
        final PacketFixture fixture = new PacketFixture();
        final ExperimentalNeckoSession active = new ExperimentalNeckoSession(
                getApplicationContext(), config, fixture::open,
                1500, "", "", true, (stage, phase) -> checkpoint(app, stage + ":" + phase),
                probeTarget);
        checkpoint(app, "controller-created");
        session = active;
        busy = true;
        used = true;
        outcome = "starting";
        new Thread(() -> {
            String started = "failed";
            String stopped = "cleanup-failed";
            try {
                started = active.start();
                checkpoint(app, "start-result:" + started);
            } catch (RuntimeException | LinkageError failure) {
                // Fixed diagnostics only.
            } finally {
                try {
                    checkpoint(app, "stop-requested");
                    stopped = active.stop();
                    checkpoint(app, "stop-result:" + stopped);
                } catch (RuntimeException | LinkageError failure) {
                    // Cleanup remains unconfirmed.
                } finally {
                    if (!fixture.closePeer()) stopped = "cleanup-failed";
                }
            }
            final String result = "running".equals(started) && "stopped".equals(stopped)
                    ? (probeTarget == null ? "local-lifecycle-ok" : "remote-https-and-local-lifecycle-ok")
                    : "start=" + started + " / stop=" + stopped;
            checkpoint(app, "result:" + result);
            MAIN.post(() -> {
                outcome = result;
                session = null;
                busy = false;
                if (!isFinishing()) finish();
            });
        }, "integration-lifecycle").start();
    }

    @Override protected void onStart() {
        super.onStart();
        MAIN.post(refresh);
    }

    @Override protected void onStop() {
        MAIN.removeCallbacks(refresh);
        super.onStop();
    }

    private void render() {
        ExperimentalNeckoSession active = session;
        status.setText("Local lifecycle and optional HTTPS probe; no Android VPN routing.\n"
                + "Result: " + outcome + "\nState: "
                + (active == null ? "inactive" : active.state())
                + "\nVPN capability: unqualified\n"
                + "One run per process. Force-stop before repeating.\n\n" + report);
        start.setEnabled(!used && !busy);
        cancel.setEnabled(busy);
    }

    private static final class PacketFixture {
        private ParcelFileDescriptor peer;

        ParcelFileDescriptor open() throws Exception {
            FileDescriptor left = new FileDescriptor();
            FileDescriptor right = new FileDescriptor();
            Os.socketpair(OsConstants.AF_UNIX,
                    OsConstants.SOCK_DGRAM | OsConstants.SOCK_CLOEXEC, 0, left, right);
            ParcelFileDescriptor owned = null;
            boolean success = false;
            try {
                owned = ParcelFileDescriptor.dup(left);
                peer = ParcelFileDescriptor.dup(right);
                success = true;
                return owned;
            } finally {
                try {
                    Os.close(left);
                } finally {
                    try {
                        Os.close(right);
                    } finally {
                        if (!success) {
                            if (owned != null) owned.close();
                            closePeer();
                        }
                    }
                }
            }
        }

        boolean closePeer() {
            if (peer == null) return true;
            try {
                peer.close();
                return true;
            } catch (Exception failure) {
                return false;
            } finally {
                peer = null;
            }
        }
    }
}
