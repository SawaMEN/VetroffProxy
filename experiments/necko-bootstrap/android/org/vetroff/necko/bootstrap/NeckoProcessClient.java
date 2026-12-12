package org.vetroff.necko.bootstrap;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.Process;
import android.os.RemoteException;

/**
 * One binding, one outstanding command, no automatic reconnect or replay.
 * All methods and listener calls belong to the Android main thread.
 * A timeout or disconnect is terminal and does not prove native shutdown.
 */
public final class NeckoProcessClient implements AutoCloseable {
    public interface Listener {
        void onConnected();
        void onReply(int requestId, int result, String state,
                     Integer exitCode, boolean failed);
        default void onReplyWithDiagnostics(int requestId, int result, String state,
                Integer exitCode, boolean failed, boolean profileReady, boolean geckoRunning) {
            onReply(requestId, result, state, exitCode, failed);
        }
        void onDisconnected(String reason);
    }

    private final Context context;
    private final ComponentName component;
    private final Listener listener;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Messenger replies = new Messenger(new Handler(
            Looper.getMainLooper(), this::receive));
    private final long timeoutMillis;
    private Messenger remote;
    private boolean bound;
    private boolean closed;
    private int sequence;
    private int pending;
    private int processPid;
    private String diagnosticReport = "";
    private String failureType = "";
    public String failureType() { requireMain(); return failureType; }
    public String diagnosticReport() { requireMain(); return diagnosticReport; }

    /** PID reported by the authenticated service, retained after disconnect. */
    public int processPid() { requireMain(); return processPid; }
    private final Runnable timeout = () -> disconnect("timeout");

    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            if (closed) return;
            if (!component.equals(name) || binder == null || remote != null) {
                disconnect("unexpected_connection");
                return;
            }
            handler.removeCallbacks(timeout);
            remote = new Messenger(binder);
            listener.onConnected();
        }
        @Override public void onServiceDisconnected(ComponentName name) {
            disconnect("service_disconnected");
        }
        @Override public void onBindingDied(ComponentName name) {
            disconnect("binding_died");
        }
        @Override public void onNullBinding(ComponentName name) {
            disconnect("null_binding");
        }
    };

    public NeckoProcessClient(Context context,
            Class<? extends NeckoProcessService> service, long timeoutMillis,
            Listener listener) {
        requireMain();
        this.context = java.util.Objects.requireNonNull(context.getApplicationContext());
        this.component = new ComponentName(this.context, service);
        this.listener = java.util.Objects.requireNonNull(listener);
        if (timeoutMillis <= 0) throw new IllegalArgumentException("timeout");
        this.timeoutMillis = timeoutMillis;
    }

    private static void requireMain() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            throw new IllegalStateException("main thread required");
        }
    }

    public boolean bind() {
        requireMain();
        if (closed || bound) return false;
        try {
            bound = context.bindService(new Intent().setComponent(component),
                    connection, Context.BIND_AUTO_CREATE);
        } catch (RuntimeException ex) {
            disconnect("bind_failed");
            return false;
        }
        if (!bound) {
            disconnect("bind_rejected");
            return false;
        }
        handler.postDelayed(timeout, timeoutMillis);
        return true;
    }

    /** Returns request ID, or zero when no command was accepted. */
    public int send(int command) {
        requireMain();
        if (closed || remote == null || pending != 0) return 0;
        if (command != NeckoProcessService.START && command != NeckoProcessService.STOP
                && command != NeckoProcessService.STATUS) {
            throw new IllegalArgumentException("command");
        }
        if (sequence == Integer.MAX_VALUE) {
            disconnect("request_ids_exhausted");
            return 0;
        }
        int id = ++sequence;
        pending = id;
        Message message = Message.obtain(null, command, NeckoProcessService.SCHEMA, id);
        message.replyTo = replies;
        try {
            remote.send(message);
        } catch (RemoteException ex) {
            disconnect("send_failed");
            return 0;
        }
        handler.postDelayed(timeout, timeoutMillis);
        return id;
    }

    private boolean receive(Message message) {
        if (closed || pending == 0 || message.sendingUid != Process.myUid()
                || message.what != NeckoProcessService.REPLY
                || message.arg1 != NeckoProcessService.SCHEMA) return true;
        Bundle data = message.peekData();
        if (data == null || data.getInt("request_id", 0) != pending) return true;
        String state = data.getString("state");
        if (state == null || message.arg2 < NeckoProcessService.OK
                || message.arg2 > NeckoProcessService.RETRY_STOP) {
            disconnect("invalid_reply");
            return true;
        }
        Integer exit = data.containsKey("exit_code") ? data.getInt("exit_code") : null;
        processPid = data.getInt("process_pid", 0);
        diagnosticReport = data.getString("diagnostic_report", "");
        failureType = data.getString("failure_type", "");
        int id = pending;
        pending = 0;
        handler.removeCallbacks(timeout);
        listener.onReplyWithDiagnostics(id, message.arg2, state, exit, data.getBoolean("failed"),
                data.getBoolean("profile_ready"), data.getBoolean("gecko_running"));
        return true;
    }

    private void disconnect(String reason) {
        if (closed) return;
        close();
        listener.onDisconnected(reason);
    }

    @Override public void close() {
        requireMain();
        if (closed) return;
        closed = true;
        handler.removeCallbacks(timeout);
        pending = 0;
        remote = null;
        if (bound) {
            bound = false;
            context.unbindService(connection);
        }
    }
}
