package com.vetroff.necko;

import java.util.ArrayList;
import java.util.List;

public final class ListenerWorkerControlTest {
    private static final class Fixture implements ListenerWorkerControl.Owner<Integer> {
        long now;
        int queries;
        int starts;
        int stops;
        boolean identityBridge = true;
        boolean identityAck = true;
        boolean ambiguousStop;
        boolean interrupted;
        final List<String> diagnostics = new ArrayList<>();
        final ListenerWorkerControl<Integer> control = new ListenerWorkerControl<>(
                this, new BoundedDispatch(task -> {
                    task.run();
                    return true;
                }), () -> now, diagnostics::add);

        @Override public ListenerWorkerControl.Pending<Boolean> queryIdentityBridge() {
            queries++;
            return timeout -> {
                check(timeout == 20000, "identity deadline");
                now += 250;
                return identityBridge;
            };
        }

        @Override public ListenerWorkerControl.Pending<ListenerWorkerControl.StartReply>
                start(Integer schema) {
            starts++;
            return timeout -> {
                check(timeout == (schema == 2 ? 19750 : 20000), "start deadline");
                if (interrupted) throw new InterruptedException();
                return new ListenerWorkerControl.StartReply(
                        schema, "listener-ready", 12345, false, identityAck);
            };
        }

        @Override public ListenerWorkerControl.Pending<ListenerWorkerControl.StopReply> stop() {
            stops++;
            return timeout -> {
                check(timeout == 10000, "stop deadline");
                return ambiguousStop ? null : new ListenerWorkerControl.StopReply(1, "stopped");
            };
        }

        @Override public String checkpoint() { return "fixture-checkpoint"; }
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
            // Fixed failure; no retry.
        }
    }

    public static void main(String[] args) throws Exception {
        Fixture normal = new Fixture();
        normal.control.start(2, 2);
        check(normal.queries == 1 && normal.starts == 1 && normal.control.port() == 12345,
                "schema 2 startup");
        check(normal.diagnostics.contains("module-schema2-confirmed"), "missing bridge diagnostic");
        rejected(() -> normal.control.start(2, 2));
        normal.control.stop();
        normal.control.stop();
        rejected(normal.control::port);
        check(normal.stops == 1 && "stopped".equals(normal.control.state()), "stop ownership");

        Fixture legacy = new Fixture();
        legacy.control.start(1, 1);
        check(legacy.queries == 0 && legacy.starts == 1, "schema 1 bridge query");
        legacy.control.stop();

        Fixture badBridge = new Fixture();
        badBridge.identityBridge = false;
        rejected(() -> badBridge.control.start(2, 2));
        check(badBridge.starts == 0 && "failed".equals(badBridge.control.state()), "invalid bridge");
        check(badBridge.diagnostics.contains("module-info-failed"), "missing failure diagnostic");
        badBridge.control.stop();
        check(badBridge.stops == 0 && "stopped".equals(badBridge.control.state()),
                "preflight failure must not invoke native stop");

        Fixture missingAck = new Fixture();
        missingAck.identityAck = false;
        rejected(() -> missingAck.control.start(2, 2));
        rejected(missingAck.control::port);
        missingAck.control.stop();
        check(missingAck.stops == 1, "partial startup not cleaned");

        Fixture ambiguous = new Fixture();
        ambiguous.control.start(2, 2);
        ambiguous.ambiguousStop = true;
        rejected(ambiguous.control::stop);
        rejected(ambiguous.control::stop);
        rejected(ambiguous.control::port);
        check(ambiguous.stops == 1, "ambiguous stop retried");

        Fixture interrupted = new Fixture();
        interrupted.interrupted = true;
        try {
            interrupted.control.start(1, 1);
            throw new AssertionError("interruption lost");
        } catch (InterruptedException expected) {
            // Propagated to owner.
        }
        check(interrupted.diagnostics.contains("start-interrupted"), "missing interrupt diagnostic");
        interrupted.control.stop();
        check(interrupted.stops == 1, "interrupted startup cleanup");

        Fixture unused = new Fixture();
        unused.control.stop();
        rejected(() -> unused.control.start(1, 1));
        check(unused.starts == 0 && unused.stops == 0, "unused listener touched");
        System.out.println("ListenerWorkerControl: seven lifecycle scenarios passed");
    }
}
