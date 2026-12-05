package com.vetroff.androidhost;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class SessionCleanupTest {
    private static void expect(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    public static void main(String[] args) throws Exception {
        List<Integer> order = new ArrayList<>();
        SessionCleanup normal = new SessionCleanup(
                () -> order.add(1), () -> order.add(2),
                () -> order.add(3), () -> order.add(4));
        expect("owned".equals(normal.state()), "initial state");
        expect("closed".equals(normal.close()), "normal close");
        expect("closed".equals(normal.close()), "repeat close");
        expect(order.equals(Arrays.asList(1, 2, 3, 4)), "cleanup order");

        for (int failed = 0; failed < 4; failed++) {
            final int failureIndex = failed;
            order.clear();
            SessionCleanup.Action[] actions = new SessionCleanup.Action[4];
            for (int i = 0; i < actions.length; i++) {
                final int index = i;
                actions[i] = () -> {
                    order.add(index + 1);
                    if (index == failureIndex) throw new Exception("private detail");
                };
            }
            SessionCleanup broken = new SessionCleanup(actions);
            expect("cleanup-failed".equals(broken.close()), "failure not retained");
            expect("cleanup-failed".equals(broken.close()), "ambiguous cleanup retried");
            expect(order.equals(Arrays.asList(1, 2, 3, 4)), "cleanup skipped");
        }

        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(2);
        AtomicReference<String> first = new AtomicReference<>();
        AtomicReference<String> second = new AtomicReference<>();
        SessionCleanup concurrent = new SessionCleanup(() -> {
            entered.countDown();
            if (!release.await(5, TimeUnit.SECONDS)) throw new Exception("fixture timeout");
        });
        Thread a = new Thread(() -> {
            try { first.set(concurrent.close()); } finally { finished.countDown(); }
        });
        Thread b = new Thread(() -> {
            try { second.set(concurrent.close()); } finally { finished.countDown(); }
        });
        a.start();
        try {
            expect(entered.await(5, TimeUnit.SECONDS), "cleanup not entered");
            expect("closing".equals(concurrent.state()), "cleanup state hidden");
            b.start();
            expect(!finished.await(50, TimeUnit.MILLISECONDS), "cleanup returned early");
        } finally {
            release.countDown();
        }
        expect(finished.await(5, TimeUnit.SECONDS), "cleanup did not join");
        expect("closed".equals(first.get()) && "closed".equals(second.get()), "different results");

        System.out.println("Session resource cleanup tests passed (6 cases)");
    }
}
