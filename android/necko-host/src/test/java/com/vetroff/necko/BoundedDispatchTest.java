package com.vetroff.necko;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public final class BoundedDispatchTest {
    private static void expect(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    public static void main(String[] args) throws Exception {
        BoundedDispatch inline = new BoundedDispatch(action -> {
            action.run();
            return true;
        });
        expect("ready".equals(inline.call(() -> "ready", 100)), "dispatch result");

        try {
            inline.call(() -> { throw new Exception("private detail"); }, 100);
            throw new AssertionError("failed operation accepted");
        } catch (IllegalStateException expected) {
            expect("Owner operation failed".equals(expected.getMessage()), "error detail leaked");
        }

        try {
            new BoundedDispatch(action -> false).call(() -> null, 100);
            throw new AssertionError("rejected dispatch accepted");
        } catch (IllegalStateException expected) {
            expect("Owner dispatch unavailable".equals(expected.getMessage()), "wrong rejection");
        }

        AtomicReference<Runnable> queued = new AtomicReference<>();
        AtomicBoolean ran = new AtomicBoolean();
        BoundedDispatch delayed = new BoundedDispatch(action -> {
            queued.set(action);
            return true;
        });
        try {
            delayed.call(() -> { ran.set(true); return null; }, 10);
            throw new AssertionError("timeout accepted");
        } catch (IllegalStateException expected) {
            expect(expected.getMessage().contains("unconfirmed"), "timeout hidden");
        }
        queued.get().run();
        expect(!ran.get(), "timed out queued task ran");

        Thread.currentThread().interrupt();
        try {
            delayed.call(() -> { ran.set(true); return null; }, 100);
            throw new AssertionError("interrupt ignored");
        } catch (InterruptedException expected) {
            queued.get().run();
            expect(!ran.get(), "interrupted queued task ran");
        }

        System.out.println("Bounded dispatch tests passed (5 cases)");
    }
}
