package com.vetroff.necko;

public final class RuntimeHostControlTest {
    private static final class Fixture implements RuntimeHostControl.Engine<String>,
            RuntimeHostControl.Scheduler {
        long now;
        boolean present;
        boolean running;
        boolean terminal;
        boolean failStart;
        boolean failBeforeCreate;
        boolean failStop;
        int starts;
        int stops;
        Runnable pending;
        Runnable shutdown;
        final RuntimeHostControl<String> control =
                new RuntimeHostControl<>(this, this, () -> now, () -> {});

        @Override public void start(String context, Runnable callback) {
            check("application".equals(context), "context mismatch");
            starts++;
            if (failBeforeCreate) throw new IllegalStateException("create failed");
            present = true;
            shutdown = callback;
            if (failStart) throw new IllegalStateException("partial startup");
        }

        @Override public boolean exists() { return present; }
        @Override public boolean running() { return running; }
        @Override public boolean terminal() { return terminal; }

        @Override public void stop() {
            stops++;
            if (failStop) throw new IllegalStateException("ambiguous shutdown");
        }

        @Override public void cancel(Runnable action) {
            if (pending == action) pending = null;
        }

        @Override public void postDelayed(Runnable action, long delayMs) {
            check(delayMs == 250 && pending == null, "poll scheduling");
            pending = action;
        }

        void tick(long time) {
            now = time;
            Runnable action = pending;
            check(action != null, "missing transition poll");
            pending = null;
            action.run();
        }

        void acknowledgeShutdown() {
            present = false;
            running = false;
            shutdown.run();
        }
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static void reject(Runnable action) {
        try {
            action.run();
            throw new AssertionError("operation unexpectedly succeeded");
        } catch (IllegalStateException expected) {
            // Fixed lifecycle error.
        }
    }

    public static void main(String[] args) {
        Fixture normal = new Fixture();
        check("idle".equals(normal.control.state()), "initial state");
        normal.control.start("application");
        reject(() -> normal.control.start("application"));
        normal.running = true;
        normal.tick(250);
        check("runtime-ready".equals(normal.control.state()) && normal.pending == null,
                "stable runtime must not poll");
        normal.control.stop();
        normal.control.stop();
        check(normal.stops == 1 && !normal.control.shutdownConfirmed(), "early stop confirmation");
        normal.acknowledgeShutdown();
        check(normal.control.shutdownConfirmed() && "stopped".equals(normal.control.state())
                && normal.pending == null, "confirmed stop");

        Fixture startupFailure = new Fixture();
        startupFailure.failStart = true;
        reject(() -> startupFailure.control.start("application"));
        check(startupFailure.stops == 1, "partial startup cleanup");
        startupFailure.acknowledgeShutdown();
        check(startupFailure.control.shutdownConfirmed()
                && "failed".equals(startupFailure.control.state()), "failure state lost");

        Fixture startupTimeout = new Fixture();
        startupTimeout.control.start("application");
        startupTimeout.tick(30000);
        check(startupTimeout.stops == 1, "startup timeout cleanup");
        startupTimeout.acknowledgeShutdown();
        check(startupTimeout.control.shutdownConfirmed(), "timeout cleanup unconfirmed");

        Fixture unexpected = new Fixture();
        unexpected.control.start("application");
        unexpected.running = true;
        unexpected.tick(250);
        unexpected.acknowledgeShutdown();
        check("failed".equals(unexpected.control.state())
                && unexpected.control.shutdownConfirmed(), "unexpected shutdown");

        Fixture timeout = new Fixture();
        timeout.control.start("application");
        timeout.control.stop();
        timeout.tick(10000);
        check("failed".equals(timeout.control.state()) && !timeout.control.shutdownConfirmed()
                && timeout.pending == null, "ambiguous shutdown timeout");
        timeout.control.stop();
        check(timeout.stops == 1, "shutdown retried");
        timeout.acknowledgeShutdown();
        check(timeout.control.shutdownConfirmed(), "late confirmation lost");

        Fixture stopFailure = new Fixture();
        stopFailure.control.start("application");
        stopFailure.failStop = true;
        reject(stopFailure.control::stop);
        stopFailure.control.stop();
        check(stopFailure.stops == 1 && !stopFailure.control.shutdownConfirmed(),
                "failed shutdown retried");
        Fixture createFailure = new Fixture();
        createFailure.failBeforeCreate = true;
        reject(() -> createFailure.control.start("application"));
        check(createFailure.stops == 0 && createFailure.control.shutdownConfirmed()
                && "failed".equals(createFailure.control.state()) && createFailure.pending == null,
                "failed create must confirm shutdown immediately");
        createFailure.control.stop();
        check(createFailure.stops == 0 && createFailure.control.shutdownConfirmed(),
                "failed create stop touched engine");

        System.out.println("RuntimeHostControl: seven lifecycle scenarios passed");
    }
}
