package com.vetroff.necko;

/** Main-thread lifecycle policy; independent of Android and Gecko for testing. */
final class RuntimeLifecycle {
    private static final long START_TIMEOUT_MS = 30000;
    private static final long STOP_TIMEOUT_MS = 10000;
    private String state = "idle";
    private long startedAt;
    private boolean failed;
    private boolean stopRequested;
    private boolean shutdownObserved;

    void start(long now) {
        if (!state.equals("idle")) {
            throw new IllegalStateException("Runtime already started");
        }
        state = "starting";
        startedAt = now;
    }

    void observe(boolean running, boolean terminal, long now) {
        if (state.equals("starting")) {
            if (terminal || now - startedAt >= START_TIMEOUT_MS) {
                fail();
            } else if (running) {
                state = "runtime-ready";
            }
        } else if (state.equals("runtime-ready") && (!running || terminal)) {
            fail();
        } else if (state.equals("stopping") && now - startedAt >= STOP_TIMEOUT_MS) {
            fail();
        }
    }

    boolean requestStop(long now) {
        if (stopRequested || shutdownObserved || (!state.equals("starting")
                && !state.equals("runtime-ready") && !state.equals("failed"))) {
            return false;
        }
        stopRequested = true;
        state = "stopping";
        startedAt = now;
        return true;
    }

    void shutdown() {
        if (shutdownObserved) {
            return;
        }
        shutdownObserved = true;
        if (!stopRequested) {
            failed = true;
        }
        state = failed ? "failed" : "stopped";
    }

    void fail() {
        failed = true;
        state = "failed";
    }

    // Only transitions need a periodic callback. A stable runtime relies
    // on native shutdown notifications and explicit host state queries.
    boolean needsMonitoring() {
        return state.equals("starting") || state.equals("stopping");
    }

    boolean shutdownConfirmed() {
        return shutdownObserved;
    }

    String state() {
        return state;
    }
}
