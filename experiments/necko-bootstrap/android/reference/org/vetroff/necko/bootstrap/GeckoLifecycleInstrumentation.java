package org.vetroff.necko.bootstrap;

import android.app.Activity;
import android.app.Instrumentation;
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
import android.os.SystemClock;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Device-only lifecycle smoke test. No network request or proxy is started. */
public final class GeckoLifecycleInstrumentation extends Instrumentation {
    private final CountDownLatch connected = new CountDownLatch(1);
    private final AtomicReference<Messenger> remote = new AtomicReference<>();
    private final LinkedBlockingQueue<Message> replies = new LinkedBlockingQueue<>(8);
    private Messenger replyTo;
    private int sequence;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            remote.set(new Messenger(binder));
            connected.countDown();
        }
        @Override public void onServiceDisconnected(ComponentName name) { disconnected(); }
        @Override public void onBindingDied(ComponentName name) { disconnected(); }
        @Override public void onNullBinding(ComponentName name) { disconnected(); }
    };

    private void disconnected() {
        remote.set(null);
        connected.countDown();
        replies.offer(Message.obtain());
    }

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    private boolean receive(Message message) {
        if (message.sendingUid == Process.myUid()
                && message.what == NeckoProcessService.REPLY
                && message.arg1 == NeckoProcessService.SCHEMA) {
            replies.offer(Message.obtain(message));
        }
        return true;
    }

    private Bundle command(int command) throws Exception {
        Messenger service = remote.get();
        if (service == null) throw new IllegalStateException("service disconnected");
        int request = ++sequence;
        Message message = Message.obtain(null, command, NeckoProcessService.SCHEMA, request);
        message.replyTo = replyTo;
        service.send(message);
        Message reply = replies.poll(5, TimeUnit.SECONDS);
        if (reply == null) throw new IllegalStateException("command timeout");
        try {
            Bundle data = reply.getData();
            if (reply.what != NeckoProcessService.REPLY
                    || reply.arg2 != NeckoProcessService.OK
                    || data.getInt("request_id") != request) {
                throw new IllegalStateException("invalid or unsuccessful command reply");
            }
            if (data.getBoolean("failed")) throw new IllegalStateException("backend failure");
            return data;
        } finally {
            reply.recycle();
        }
    }

    private Bundle awaitState(boolean running, long timeoutMs) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + timeoutMs;
        while (SystemClock.elapsedRealtime() < deadline) {
            Bundle state = command(NeckoProcessService.STATUS);
            if (running) {
                if (state.getBoolean("profile_ready") && state.getBoolean("gecko_running")) {
                    if (!"ACTIVE".equals(state.getString("state"))) {
                        throw new IllegalStateException("unexpected session state");
                    }
                    return state;
                }
                if ("TERMINATED".equals(state.getString("state"))) {
                    throw new IllegalStateException("runtime exited before readiness");
                }
            } else if ("TERMINATED".equals(state.getString("state"))) {
                if (state.getInt("exit_code", -1) != 0
                        || state.getBoolean("gecko_running")) {
                    throw new IllegalStateException("unclean terminal state");
                }
                return state;
            }
            Thread.sleep(200);
        }
        throw new IllegalStateException(running ? "Gecko readiness timeout" : "shutdown timeout");
    }

    @Override public void onStart() {
        Context context = getTargetContext();
        Bundle result = new Bundle();
        int code = Activity.RESULT_CANCELED;
        boolean bound = false;
        try {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                throw new IllegalStateException("instrumentation worker required");
            }
            replyTo = new Messenger(new Handler(Looper.getMainLooper(), this::receive));
            bound = context.bindService(new Intent(context, OfficialGeckoService.class),
                    connection, Context.BIND_AUTO_CREATE);
            if (!bound || !connected.await(10, TimeUnit.SECONDS) || remote.get() == null) {
                throw new IllegalStateException("service binding failed");
            }
            if (!"NEW".equals(command(NeckoProcessService.STATUS).getString("state"))) {
                throw new IllegalStateException("fresh process required");
            }
            long start = SystemClock.elapsedRealtime();
            command(NeckoProcessService.START);
            awaitState(true, 60_000);
            result.putLong("startup_ms", SystemClock.elapsedRealtime() - start);
            long stop = SystemClock.elapsedRealtime();
            command(NeckoProcessService.STOP);
            awaitState(false, 30_000);
            result.putLong("shutdown_ms", SystemClock.elapsedRealtime() - stop);
            result.putString("result", "PASS: profile ready, running, clean shutdown");
            code = Activity.RESULT_OK;
        } catch (Exception | AssertionError | LinkageError failure) {
            result.putString("result", "FAIL: " + failure);
        } finally {
            if (bound) context.unbindService(connection);
            finish(code, result);
        }
    }
}
