package com.vetroff.androidhost;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class SessionControllerTest {
    private static void expect(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    private static SessionController.Stage stage(List<Integer> order, int id,
            int failStart, int failStop) {
        return new SessionController.Stage() {
            @Override public void start() throws Exception {
                order.add(id);
                if (id == failStart) throw new Exception("private start detail");
            }
            @Override public void stop() throws Exception {
                order.add(-id);
                if (id == failStop) throw new Exception("private stop detail");
            }
        };
    }

    private static SessionController controller(List<Integer> order, int failStart, int failStop) {
        return new SessionController(stage(order, 1, failStart, failStop),
                stage(order, 2, failStart, failStop), stage(order, 3, failStart, failStop),
                stage(order, 4, failStart, failStop));
    }

    public static void main(String[] args) throws Exception {
        List<Integer> order = new ArrayList<>();
        SessionController normal = controller(order, 0, 0);
        expect("running".equals(normal.start()), "startup failed");
        expect("stopped".equals(normal.stop()), "shutdown failed");
        expect("stopped".equals(normal.stop()), "shutdown not idempotent");
        expect("stopped".equals(normal.start()), "restart permitted");
        expect(order.equals(Arrays.asList(1, 2, 3, 4, -4, -3, -2, -1)), "order mismatch");

        for (int failure = 1; failure <= 4; failure++) {
            order.clear();
            SessionController broken = controller(order, failure, 0);
            expect("failed".equals(broken.start()), "startup failure not retained");
            List<Integer> expected = new ArrayList<>();
            for (int i = 1; i <= failure; i++) expected.add(i);
            for (int i = failure; i >= 1; i--) expected.add(-i);
            expect(order.equals(expected), "partial startup cleanup mismatch");
            expect("failed".equals(broken.stop()) && order.equals(expected), "failure retried");
        }

        order.clear();
        SessionController brokenCleanup = controller(order, 3, 2);
        expect("cleanup-failed".equals(brokenCleanup.start()), "ambiguous cleanup hidden");
        expect(order.equals(Arrays.asList(1, 2, 3, -3, -2, -1)), "remaining cleanup skipped");
        expect("cleanup-failed".equals(brokenCleanup.stop()), "cleanup failure erased");

        order.clear();
        SessionController neverStarted = controller(order, 0, 0);
        neverStarted.requestStop();
        expect("stopped".equals(neverStarted.start()) && order.isEmpty(), "cancel before startup");

        order.clear();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(2);
        SessionController.Stage blocked = new SessionController.Stage() {
            @Override public void start() throws Exception {
                order.add(1);
                entered.countDown();
                if (!release.await(5, TimeUnit.SECONDS)) throw new Exception("fixture timeout");
            }
            @Override public void stop() { order.add(-1); }
        };
        SessionController cancelled = new SessionController(blocked, stage(order, 2, 0, 0),
                stage(order, 3, 0, 0), stage(order, 4, 0, 0));
        AtomicReference<String> startResult = new AtomicReference<>();
        AtomicReference<String> stopResult = new AtomicReference<>();
        Thread a = new Thread(() -> {
            try { startResult.set(cancelled.start()); } finally { finished.countDown(); }
        });
        Thread b = new Thread(() -> {
            try { stopResult.set(cancelled.stop()); } finally { finished.countDown(); }
        });
        a.start();
        try {
            expect(entered.await(5, TimeUnit.SECONDS), "stage not entered");
            cancelled.requestStop();
            expect("stopping".equals(cancelled.state()), "cancellation not visible");
            b.start();
            expect(!finished.await(50, TimeUnit.MILLISECONDS), "returned before stage cleanup");
        } finally {
            release.countDown();
        }
        expect(finished.await(5, TimeUnit.SECONDS), "cleanup did not join");
        expect("stopped".equals(startResult.get()) && "stopped".equals(stopResult.get()), "cancel result");
        expect(order.equals(Arrays.asList(1, -1)), "started stage after cancellation");

        order.clear();
        SessionCleanup interruptedCleanup = new SessionCleanup(
                () -> { order.add(1); throw new InterruptedException(); },
                () -> { order.add(2); expect(!Thread.currentThread().isInterrupted(), "cleanup interrupted"); });
        expect("cleanup-failed".equals(interruptedCleanup.close()), "interruption lost");
        expect(Thread.interrupted() && order.equals(Arrays.asList(1, 2)), "interrupt status not restored");

        order.clear();
        List<String> checkpoints = new ArrayList<>();
        SessionController observed = new SessionController(stage(order, 1, 0, 0),
                stage(order, 2, 2, 0), stage(order, 3, 0, 0), stage(order, 4, 0, 0),
                (name, phase) -> checkpoints.add(name + ":" + phase));
        expect("failed".equals(observed.start()), "observed failure");
        expect(checkpoints.equals(Arrays.asList("runtime:starting", "runtime:started",
                "listener:starting", "listener:start-failed", "listener:stopping",
                "listener:stopped", "runtime:stopping", "runtime:stopped")), "checkpoint ordering");

        order.clear();
        SessionController brokenObserver = new SessionController(stage(order, 1, 0, 0),
                stage(order, 2, 0, 0), stage(order, 3, 0, 0), stage(order, 4, 0, 0),
                (name, phase) -> { throw new IllegalStateException("diagnostic failed"); });
        expect("running".equals(brokenObserver.start()), "observer prevented startup");
        expect("stopped".equals(brokenObserver.stop()), "observer prevented cleanup");

        System.out.println("Session controller tests passed (11 cases)");
    }
}
