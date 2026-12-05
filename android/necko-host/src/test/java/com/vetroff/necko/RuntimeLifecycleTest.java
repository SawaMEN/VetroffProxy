package com.vetroff.necko;

public final class RuntimeLifecycleTest {
    private static void expect(RuntimeLifecycle lifecycle, String state) {
        if (!lifecycle.state().equals(state)) {
            throw new AssertionError("Expected " + state + ", got " + lifecycle.state());
        }
    }

    public static void main(String[] args) {
        RuntimeLifecycle normal = new RuntimeLifecycle();
        expect(normal, "idle");
        normal.start(0);
        normal.observe(false, false, 1000);
        expect(normal, "starting");
        normal.observe(true, false, 2000);
        expect(normal, "runtime-ready");
        if (!normal.requestStop(3000) || normal.requestStop(4000)) {
            throw new AssertionError("Shutdown is not idempotent");
        }
        normal.shutdown();
        expect(normal, "stopped");
        try {
            normal.start(5000);
            throw new AssertionError("Restart allowed");
        } catch (IllegalStateException expected) {
        }

        RuntimeLifecycle timeout = new RuntimeLifecycle();
        timeout.start(100);
        timeout.observe(false, false, 30100);
        expect(timeout, "failed");
        timeout.observe(true, false, 30101);
        expect(timeout, "failed");

        RuntimeLifecycle shutdownTimeout = new RuntimeLifecycle();
        shutdownTimeout.start(0);
        shutdownTimeout.observe(true, false, 1);
        shutdownTimeout.requestStop(2);
        shutdownTimeout.observe(true, false, 10002);
        expect(shutdownTimeout, "failed");

        RuntimeLifecycle unexpected = new RuntimeLifecycle();
        unexpected.start(0);
        unexpected.observe(true, false, 1);
        unexpected.shutdown();
        expect(unexpected, "failed");

        RuntimeLifecycle terminal = new RuntimeLifecycle();
        terminal.start(0);
        terminal.observe(true, true, 1);
        expect(terminal, "failed");
        // A duplicate native delegate callback must not rewrite a successful
        // shutdown into a failure.
        normal.shutdown();
        expect(normal, "stopped");

        // Cleanup of a startup failure must retain the original failure.
        if (!timeout.requestStop(30102)) {
            throw new AssertionError("Failed startup cannot request cleanup");
        }
        expect(timeout, "stopping");
        timeout.shutdown();
        expect(timeout, "failed");
        if (timeout.requestStop(30103)) {
            throw new AssertionError("Shutdown already observed");
        }

        // A timeout cannot permit another native shutdown invocation.
        if (shutdownTimeout.requestStop(10003)) {
            throw new AssertionError("Ambiguous shutdown retried");
        }
        shutdownTimeout.shutdown();
        expect(shutdownTimeout, "failed");
        shutdownTimeout.shutdown();
        expect(shutdownTimeout, "failed");

        if (unexpected.requestStop(5)) {
            throw new AssertionError("Unexpected native exit is already terminal");
        }
        unexpected.shutdown();
        expect(unexpected, "failed");

        RuntimeLifecycle monitored = new RuntimeLifecycle();
        if (monitored.needsMonitoring()) {
            throw new AssertionError("Idle lifecycle scheduled work");
        }
        monitored.start(0);
        if (!monitored.needsMonitoring()) {
            throw new AssertionError("Startup not monitored");
        }
        monitored.observe(true, false, 1);
        if (monitored.needsMonitoring()) {
            throw new AssertionError("Ready lifecycle scheduled periodic work");
        }
        monitored.requestStop(2);
        if (!monitored.needsMonitoring()) {
            throw new AssertionError("Shutdown not monitored");
        }
        monitored.observe(true, false, 10002);
        if (monitored.needsMonitoring()) {
            throw new AssertionError("Terminal timeout scheduled work");
        }
        monitored.shutdown();
        if (monitored.needsMonitoring()) {
            throw new AssertionError("Late callback restarted monitoring");
        }

        RuntimeLifecycle cleanup = new RuntimeLifecycle();
        cleanup.start(0);
        cleanup.observe(false, false, 30000);
        if (cleanup.needsMonitoring() || !cleanup.requestStop(30001)
                || !cleanup.needsMonitoring()) {
            throw new AssertionError("Failure cleanup monitoring incorrect");
        }
        cleanup.shutdown();
        expect(cleanup, "failed");
        if (cleanup.needsMonitoring()) {
            throw new AssertionError("Completed failure cleanup scheduled work");
        }

        if (!normal.shutdownConfirmed() || !timeout.shutdownConfirmed()
                || !shutdownTimeout.shutdownConfirmed() || terminal.shutdownConfirmed()) {
            throw new AssertionError("Native confirmation confused with failure state");
        }
        RuntimeLifecycle pending = new RuntimeLifecycle();
        pending.start(0);
        pending.requestStop(1);
        pending.observe(false, false, 10001);
        if (pending.shutdownConfirmed()) {
            throw new AssertionError("Timeout treated as native shutdown");
        }
        pending.shutdown();
        if (!pending.shutdownConfirmed()) {
            throw new AssertionError("Late native shutdown not confirmed");
        }

        System.out.println("Runtime lifecycle tests passed (12 cases)");
    }
}
