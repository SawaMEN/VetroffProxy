package com.vetroff.androidhost;

import java.util.Arrays;
import java.util.Objects;

/**
 * One-shot experimental session coordinator. The application supplies bounded
 * platform operations; this class does not implement VpnService or Gecko IPC.
 * Start and stop are blocking worker operations. requestStop is nonblocking.
 */
public final class SessionController {
    public interface Stage {
        void start() throws Exception;

        // Must release even a partially initialized stage, be safe after a
        // failed start, and return only after cleanup is confirmed.
        void stop() throws Exception;
    }

    /** Fixed stage/phase labels only. Must not block indefinitely or reenter. */
    public interface StageObserver {
        void checkpoint(String stage, String phase);
    }

    private static final String[] STAGE_NAMES = {"runtime", "listener", "descriptor", "tun"};
    private final StageObserver observer;
    private final Stage[] stages;
    private final Object signal = new Object();
    private volatile String state = "idle";
    private volatile boolean cancelled;
    private int attempted;

    public SessionController(Stage runtime, Stage listener, Stage descriptor, Stage tun) {
        this(runtime, listener, descriptor, tun, (stage, phase) -> {});
    }

    public SessionController(Stage runtime, Stage listener, Stage descriptor, Stage tun,
            StageObserver observer) {
        this.observer = Objects.requireNonNull(observer);
        stages = new Stage[] {
            Objects.requireNonNull(runtime), Objects.requireNonNull(listener),
            Objects.requireNonNull(descriptor), Objects.requireNonNull(tun)
        };
    }

    private void checkpoint(int index, String phase) {
        try {
            observer.checkpoint(STAGE_NAMES[index], phase);
        } catch (RuntimeException | LinkageError ignored) {
            // Diagnostics must not prevent startup or cleanup.
        }
    }

    private void runStage(int index, Stage stage, boolean starting) throws Exception {
        checkpoint(index, starting ? "starting" : "stopping");
        boolean ok = false;
        try {
            if (starting) stage.start(); else stage.stop();
            ok = true;
        } finally {
            checkpoint(index, ok ? (starting ? "started" : "stopped")
                    : (starting ? "start-failed" : "stop-failed"));
        }
    }

    /** Local session state, not remote reachability or device qualification. */
    public String state() {
        return state;
    }

    /** Record cancellation without waiting for a currently executing stage. */
    public void requestStop() {
        synchronized (signal) {
            cancelled = true;
            if ("starting".equals(state) || "running".equals(state)) {
                state = "stopping";
            }
        }
    }

    /**
     * Run stages in order on a worker. Cancellation is checked between stages.
     * Each stage must enforce its own deadline; the controller cannot forcibly
     * interrupt native code. No stage is automatically retried.
     */
    public synchronized String start() {
        synchronized (signal) {
            if (!"idle".equals(state)) {
                return state;
            }
            if (cancelled) {
                Arrays.fill(stages, null);
                state = "stopped";
                return state;
            }
            state = "starting";
        }
        boolean failed = false;
        boolean interrupted = false;
        boolean committed = false;
        try {
            for (Stage stage : stages) {
                synchronized (signal) {
                    if (cancelled) {
                        break;
                    }
                    // Register before start so a partial acquisition is owned.
                    attempted++;
                }
                runStage(attempted - 1, stage, true);
            }
            synchronized (signal) {
                if (!cancelled) {
                    state = "running";
                    committed = true;
                    return state;
                }
            }
        } catch (InterruptedException failure) {
            interrupted = true;
            failed = true;
        } catch (Exception | LinkageError failure) {
            failed = true;
        } finally {
            if (!committed) {
                release(failed);
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
        return state;
    }

    /**
     * Request cancellation, then join startup and release all attempted stages
     * in reverse order. A running session requires this worker call after
     * requestStop(). Concurrent callers observe the same terminal result.
     */
    public String stop() {
        requestStop();
        synchronized (this) {
            if ("idle".equals(state) || "stopping".equals(state)) {
                release(false);
            }
            return state;
        }
    }

    private void release(boolean startupFailed) {
        synchronized (signal) {
            state = "stopping";
        }
        SessionCleanup.Action[] actions = new SessionCleanup.Action[attempted];
        for (int i = 0; i < attempted; i++) {
            final int index = attempted - 1 - i;
            final Stage stage = stages[index];
            actions[i] = () -> runStage(index, stage, false);
        }
        attempted = 0;
        Arrays.fill(stages, null);
        String result = "cleanup-failed";
        try {
            result = new SessionCleanup(actions).close();
        } finally {
            synchronized (signal) {
                state = "closed".equals(result)
                        ? (startupFailed ? "failed" : "stopped") : "cleanup-failed";
            }
        }
    }
}
