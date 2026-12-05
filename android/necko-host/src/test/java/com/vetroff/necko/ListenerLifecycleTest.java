package com.vetroff.necko;

public final class ListenerLifecycleTest {
    private static void expect(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    private static void reject(Runnable action) {
        try {
            action.run();
            throw new AssertionError("Unexpected successful operation");
        } catch (IllegalStateException expected) {
            // Fixed error, not native data.
        }
    }

    public static void main(String[] args) {
        ListenerLifecycle normal = new ListenerLifecycle();
        reject(normal::port);
        normal.begin();
        normal.ready(1, "listener-ready", 12345, false);
        expect(normal.port() == 12345, "port mismatch");
        expect(normal.beginStop(), "stop not requested");
        reject(normal::port);
        normal.stopped(1, "stopped");
        expect(!normal.beginStop(), "stop not idempotent");
        reject(normal::begin);

        for (int i = 0; i < 5; i++) {
            ListenerLifecycle invalid = new ListenerLifecycle();
            invalid.begin();
            final int test = i;
            reject(() -> invalid.ready(test == 0 ? 2 : 1,
                    test == 1 ? "starting" : "listener-ready",
                    test == 2 ? 0 : test == 3 ? 65536 : 12345, test == 4));
            expect("failed".equals(invalid.state()), "invalid reply accepted");
            reject(invalid::port);
            expect(invalid.beginStop(), "partial start not cleaned");
            invalid.stopped(1, "stopped");
        }

        ListenerLifecycle failed = new ListenerLifecycle();
        failed.begin();
        failed.fail();
        expect(failed.beginStop(), "failed start not cleaned");
        reject(() -> failed.stopped(1, "failed"));
        reject(failed::beginStop);
        reject(failed::port);

        ListenerLifecycle wrongSchema = new ListenerLifecycle();
        wrongSchema.begin();
        wrongSchema.ready(1, "listener-ready", 1, false);
        wrongSchema.beginStop();
        reject(() -> wrongSchema.stopped(2, "stopped"));
        reject(wrongSchema::beginStop);

        ListenerLifecycle unused = new ListenerLifecycle();
        expect(!unused.beginStop(), "unused listener issued stop");
        reject(unused::begin);

        ListenerLifecycle identity = new ListenerLifecycle();
        identity.begin();
        identity.ready(2, 2, "listener-ready", 12345, false, true);
        expect(identity.port() == 12345, "identity port mismatch");
        identity.beginStop();
        identity.stopped(1, "stopped");

        ListenerLifecycle downgrade = new ListenerLifecycle();
        downgrade.begin();
        reject(() -> downgrade.ready(2, 1, "listener-ready", 12345, false, true));

        ListenerLifecycle missingAck = new ListenerLifecycle();
        missingAck.begin();
        reject(() -> missingAck.ready(2, 2, "listener-ready", 12345, false, false));

        System.out.println("Listener lifecycle tests passed (12 cases)");
    }
}
