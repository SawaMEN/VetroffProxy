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
        System.out.println("Runtime lifecycle tests passed (5 cases)");
    }
}
