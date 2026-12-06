package com.vetroff.necko;

public final class RuntimeWorkerControlTest {
    private static final class Fixture implements RuntimeWorkerControl.Owner<String> {
        long now;
        int starts;
        int stops;
        int observations;
        int confirmations;
        boolean failStart;
        boolean neverReady;
        boolean neverStop;
        boolean interruptSleep;
        final RuntimeWorkerControl<String> control = new RuntimeWorkerControl<>(
                this, "application", new BoundedDispatch(task -> {
                    task.run();
                    return true;
                }), () -> now, millis -> {
                    if (interruptSleep) throw new InterruptedException();
                    now += millis;
                });

        @Override public void start(String context) {
            check("application".equals(context), "context lost");
            starts++;
            if (failStart) throw new IllegalStateException("fixture failure");
        }

        @Override public String state() {
            observations++;
            return neverReady || observations < 3 ? "starting" : "runtime-ready";
        }

        @Override public void stop() { stops++; }

        @Override public boolean shutdownConfirmed() {
            confirmations++;
            return !neverStop && confirmations >= 2;
        }
    }

    private interface Operation {
        void run() throws Exception;
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static void rejected(Operation action) throws Exception {
        try {
            action.run();
            throw new AssertionError("operation unexpectedly succeeded");
        } catch (IllegalStateException expected) {
            // Terminal or ambiguous operations must not be retried.
        }
    }

    public static void main(String[] args) throws Exception {
        Fixture normal = new Fixture();
        normal.control.start();
        check(normal.starts == 1 && normal.observations == 3 && normal.now == 200,
                "readiness polling");
        rejected(normal.control::start);
        normal.control.stop();
        normal.control.stop();
        check(normal.stops == 1 && normal.confirmations == 2, "confirmed stop");

        Fixture unused = new Fixture();
        unused.control.stop();
        rejected(unused.control::start);
        check(unused.starts == 0 && unused.stops == 0, "unused owner touched");

        Fixture failed = new Fixture();
        failed.failStart = true;
        rejected(failed.control::start);
        rejected(failed.control::start);
        failed.control.stop();
        check(failed.starts == 1 && failed.stops == 1, "failed startup cleanup");

        Fixture startupTimeout = new Fixture();
        startupTimeout.neverReady = true;
        rejected(startupTimeout.control::start);
        check(startupTimeout.now == 35000, "startup deadline");
        startupTimeout.control.stop();

        Fixture stopTimeout = new Fixture();
        stopTimeout.control.start();
        stopTimeout.neverStop = true;
        rejected(stopTimeout.control::stop);
        check(stopTimeout.now == 15200, "shutdown deadline");
        rejected(stopTimeout.control::stop);
        check(stopTimeout.stops == 1, "ambiguous stop retried");

        Fixture interrupted = new Fixture();
        interrupted.interruptSleep = true;
        try {
            interrupted.control.start();
            throw new AssertionError("interruption lost");
        } catch (InterruptedException expected) {
            interrupted.interruptSleep = false;
        }
        rejected(interrupted.control::start);
        interrupted.control.stop();
        check(interrupted.stops == 1, "interrupted startup cleanup");
        System.out.println("RuntimeWorkerControl: six lifecycle scenarios passed");
    }
}
