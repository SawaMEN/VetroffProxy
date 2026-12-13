package com.vetroff.necko;

/**
 * Owner-thread lifecycle for the isolated diagnostic runtime. ACTIVE alone
 * is not readiness. An expired deadline or disconnect is terminal for this
 * observation session, not evidence that the remote process has stopped.
 */
public final class IsolatedRuntimeLifecycle {
    private final RuntimeLifecycle lifecycle = new RuntimeLifecycle();
    private boolean started;
    private boolean stopRequested;
    private boolean terminal;
    private long lastNow;
    private String failureReason = "";

    public void start(long now) {
        lifecycle.start(now);
        started = true;
        lastNow = now;
    }

    private void fail(String reason) {
        if (terminal) return;
        terminal = true;
        failureReason = reason;
        lifecycle.fail();
    }

    /** Independent of IPC replies; caller supplies a monotonic clock. */
    public void tick(long now) {
        if (!started || terminal) return;
        if (now < lastNow) {
            fail("clock_regression");
            return;
        }
        lastNow = now;
        String before = lifecycle.state();
        // Advance the shared policy's deadlines without inventing a change
        // in readiness. In particular, do this before any terminal reply.
        lifecycle.observe("runtime-ready".equals(before), false, now);
        if ("failed".equals(lifecycle.state())) {
            fail("starting".equals(before) ? "start_timeout" :
                    "stopping".equals(before) ? "stop_timeout" : "invalid_lifecycle");
        }
    }

    /** Consume a correlated, authenticated reply from the same private session. */
    public void observe(String remote, Integer exit, boolean failed, boolean ready, long now) {
        tick(now);
        if (!started || terminal) return;
        if ("TERMINATED".equals(remote)) {
            if (failed || exit == null || exit != 0 || ready) {
                fail("invalid_exit");
                return;
            }
            lifecycle.shutdown();
            terminal = true;
            if (!stopRequested) failureReason = "unexpected_exit";
            return;
        }
        if (failed || exit != null ||
                (!"ACTIVE".equals(remote) && !"STOP_REQUESTED".equals(remote)) ||
                ("STOP_REQUESTED".equals(remote) && !stopRequested)) {
            fail("invalid_reply");
            return;
        }
        lifecycle.observe("ACTIVE".equals(remote) && ready, false, now);
        if ("failed".equals(lifecycle.state())) fail("readiness_lost");
    }

    public boolean requestStop(long now) {
        tick(now);
        if (terminal || !started || !lifecycle.requestStop(now)) return false;
        stopRequested = true;
        return true;
    }

    public void disconnected() {
        if (!started || terminal) return;
        fail("disconnected");
    }

    public String state() { return lifecycle.state(); }

    public String failureReason() { return failureReason; }

    public boolean shutdownConfirmed() { return lifecycle.shutdownConfirmed(); }
}
