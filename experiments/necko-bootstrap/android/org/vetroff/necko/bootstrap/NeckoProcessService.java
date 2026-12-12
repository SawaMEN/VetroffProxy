package org.vetroff.necko.bootstrap;

import android.app.Service;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.Process;
import android.os.RemoteException;
import android.util.Log;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Experimental bound-service base. A concrete application-owned subclass
 * must supply a real backend and be non-exported in a dedicated process.
 * No Gecko loading or networking is implemented here.
 */
public abstract class NeckoProcessService extends Service {
    public static final int SCHEMA = 1;
    public static final int START = 1;
    public static final int STOP = 2;
    public static final int STATUS = 3;
    public static final int REPLY = 4;
    public static final int OK = 0;
    public static final int REJECTED = 1;
    public static final int UNAVAILABLE = 2;
    public static final int INVALID_COMMAND = 3;
    public static final int RETRY_STOP = 4;

    private static final AtomicBoolean PROCESS_CLAIMED = new AtomicBoolean();
    private ProcessSession session;
    private Messenger messenger;
    private boolean destroyed;

    // Called on the service main thread. Must construct only a lightweight
    // backend; actual initialization belongs in Backend.run().
    protected abstract ProcessSession.Backend createBackend();

    // Optional host-specific diagnostics, not a network readiness signal.
    protected void appendDiagnostics(Bundle data) {}

    @Override public void onCreate() {
        super.onCreate();
        if (PROCESS_CLAIMED.compareAndSet(false, true)) {
            try {
                session = new ProcessSession(createBackend());
            } catch (RuntimeException ex) {
                Log.e("VetroffNecko", "Backend construction failed");
            }
        }
        messenger = new Messenger(new Handler(Looper.getMainLooper(), this::handle));
    }

    @Override public final IBinder onBind(Intent intent) {
        return messenger.getBinder();
    }

    private boolean handle(Message command) {
        // Messenger supplies the sender UID; do not trust data in the bundle.
        if (command.sendingUid != Process.myUid() || command.replyTo == null) {
            return true;
        }
        int result = OK;
        if (destroyed) {
            result = UNAVAILABLE;
        } else if (command.arg1 != SCHEMA) {
            result = INVALID_COMMAND;
        } else if (session == null) {
            result = UNAVAILABLE;
        } else {
            try {
                switch (command.what) {
                    case START:
                        if (!session.start()) result = REJECTED;
                        break;
                    case STOP:
                        if (!session.requestStop()) result = RETRY_STOP;
                        break;
                    case STATUS:
                        break;
                    default:
                        result = INVALID_COMMAND;
                }
            } catch (RuntimeException ex) {
                result = REJECTED;
            }
        }
        Message reply = Message.obtain(null, REPLY, SCHEMA, result);
        Bundle data = new Bundle();
        // Correlation is a primitive field; arbitrary extras are not parsed.
        data.putInt("request_id", command.arg2);
        if (session == null) {
            data.putString("state", "UNAVAILABLE");
        } else {
            synchronized (session) {
                data.putString("state", session.state().name());
                Integer exit = session.exitCode();
                if (exit != null) data.putInt("exit_code", exit);
                Throwable failure = session.failure();
                data.putBoolean("failed", failure != null);
                if (failure != null) data.putString("failure_type", failure.getClass().getName());
            }
        }
        // ACTIVE is not proof of network readiness.
        if (!destroyed && session != null) appendDiagnostics(data);
        reply.setData(data);
        try {
            command.replyTo.send(reply);
        } catch (RemoteException ex) {
            Log.w("VetroffNecko", "Command reply unavailable");
        }
        return true;
    }

    @Override public void onDestroy() {
        destroyed = true;
        if (session != null) {
            try {
                if (!session.requestStop()) {
                    Log.w("VetroffNecko", "Stop wake failed; process retirement required");
                }
            } catch (RuntimeException ex) {
                Log.w("VetroffNecko", "Stop failed; process retirement required");
            }
        }
        // Do not block the UI thread, unload libxul or kill a shared process.
        super.onDestroy();
    }
}
