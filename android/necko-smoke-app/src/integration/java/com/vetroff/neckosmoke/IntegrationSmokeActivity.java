package com.vetroff.neckosmoke;

import android.app.Activity;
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
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import com.vetroff.necko.NeckoTransportConfig;
import com.vetroff.necko.integration.ExperimentalNeckoSession;
import java.io.FileDescriptor;

/** Local lifecycle diagnostic only; no VPN permission, routes or packet injection. */
public final class IntegrationSmokeActivity extends Activity {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile ExperimentalNeckoSession session;
    private static volatile String outcome = "idle";
    private static boolean used;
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
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(24, 48, 24, 24);
        status = new TextView(this);
        form.addView(status);
        EditText host = field(form, "Your Vetroff server", InputType.TYPE_CLASS_TEXT);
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
        start = new Button(this);
        start.setText("Run local integration lifecycle");
        start.setOnClickListener(v -> {
            if (used || busy) return;
            try {
                NeckoTransportConfig cfg = new NeckoTransportConfig(
                        host.getText().toString().trim(),
                        Integer.parseInt(port.getText().toString()),
                        user.getText().toString(), pass.getText().toString(),
                        mode.getSelectedItem().toString(), 16);
                runTest(cfg);
            } catch (RuntimeException | LinkageError failure) {
                outcome = "invalid-config-or-initialization";
            } finally {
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

    private void runTest(NeckoTransportConfig config) {
        // The peer remains open until the native stack and its duplicate
        // descriptor have been stopped. No packets are sent to it.
        final PacketFixture fixture = new PacketFixture();
        final ExperimentalNeckoSession active = new ExperimentalNeckoSession(
                getApplicationContext(), config, fixture::open,
                1500, "", "", true);
        session = active;
        busy = true;
        used = true;
        outcome = "starting";
        new Thread(() -> {
            String started = "failed";
            String stopped = "cleanup-failed";
            try {
                started = active.start();
            } catch (RuntimeException | LinkageError failure) {
                // Fixed diagnostics only.
            } finally {
                try {
                    stopped = active.stop();
                } catch (RuntimeException | LinkageError failure) {
                    // Cleanup remains unconfirmed.
                } finally {
                    if (!fixture.closePeer()) stopped = "cleanup-failed";
                }
            }
            final String result = "running".equals(started) && "stopped".equals(stopped)
                    ? "local-lifecycle-ok" : "start=" + started + " / stop=" + stopped;
            MAIN.post(() -> {
                outcome = result;
                session = null;
                busy = false;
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
        status.setText("Local lifecycle only; no Android VPN routing.\n"
                + "Result: " + outcome + "\nState: "
                + (active == null ? "inactive" : active.state())
                + "\nVPN capability: unqualified\n"
                + "One run per process. Force-stop before repeating.");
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
