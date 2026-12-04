package com.vetroff.necko;

/** Main-thread lifecycle policy; independent of Android and Gecko for testing. */
final class RuntimeLifecycle {
    private static final long START_TIMEOUT_MS = 30000;
    private static final long STOP_TIMEOUT_MS = 10000;
    private String state = "idle";
    private long startedAt;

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
                state = "failed";
            } else if (running) {
                state = "runtime-ready";
            }
        } else if (state.equals("runtime-ready") && (!running || terminal)) {
            state = "failed";
        } else if (state.equals("stopping") && now - startedAt >= STOP_TIMEOUT_MS) {
            state = "failed";
        }
    }

    boolean requestStop(long now) {
        if (!state.equals("starting") && !state.equals("runtime-ready")
                && !state.equals("failed")) {
            return false;
        }
        state = "stopping";
        startedAt = now;
        return true;
    }

    void shutdown() {
        state = state.equals("stopping") ? "stopped" : "failed";
    }

    void fail() {
        state = "failed";
    }

    String state() {
        return state;
    }
}
