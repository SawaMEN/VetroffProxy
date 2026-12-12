package com.vetroff.necko;

/**
 * Owner-thread lifecycle for an isolated runtime controlled by a host IPC
 * adapter. ACTIVE alone is not readiness. Disconnect is never clean shutdown.
 * No transport, routing or fallback decisions belong here.
 */
public final class IsolatedRuntimeLifecycle {
    private final RuntimeLifecycle lifecycle = new RuntimeLifecycle();
    private boolean started;
    private boolean stopRequested;
    private boolean terminal;

    public void start(long now) {
        lifecycle.start(now);
        started = true;
    }

    /** Consume a correlated, authenticated reply from the same private session. */
    public void observe(String remote, Integer exit, boolean failed, boolean ready, long now) {
        if (!started || terminal) return;
        if ("TERMINATED".equals(remote)) {
            terminal = true;
            if (!failed && exit != null && exit == 0 && !ready) {
                lifecycle.shutdown();
            } else {
                lifecycle.fail();
            }
            return;
        }
        if (failed || exit != null ||
                (!"ACTIVE".equals(remote) && !"STOP_REQUESTED".equals(remote)) ||
                ("STOP_REQUESTED".equals(remote) && !stopRequested)) {
            disconnected();
            return;
        }
        lifecycle.observe("ACTIVE".equals(remote) && ready, false, now);
    }

    public boolean requestStop(long now) {
        if (terminal || !started || !lifecycle.requestStop(now)) return false;
        stopRequested = true;
        return true;
    }

    public void disconnected() {
        if (!started || terminal) return;
        terminal = true;
        lifecycle.fail();
    }

    public String state() { return lifecycle.state(); }

    public boolean shutdownConfirmed() { return lifecycle.shutdownConfirmed(); }
}
