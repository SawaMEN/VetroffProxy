package org.vetroff.necko.bootstrap;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class ProcessSessionTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }
    private static final class Fixture implements ProcessSession.Backend {
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch stop = new CountDownLatch(1);
        final AtomicInteger runs = new AtomicInteger();
        final AtomicInteger wakes = new AtomicInteger();
        @Override public int run() throws InterruptedException {
            runs.incrementAndGet();
            entered.countDown();
            if (!stop.await(5, TimeUnit.SECONDS)) throw new AssertionError("stop timeout");
            return 7;
        }
        @Override public boolean requestStop() {
            if (wakes.incrementAndGet() == 1) return false;
            stop.countDown();
            return true;
        }
    }

    public static void main(String[] args) throws Exception {
        Fixture early = new Fixture();
        ProcessSession never = new ProcessSession(early);
        check(never.requestStop());
        check(never.state() == ProcessSession.State.TERMINATED);
        check(!never.start());
        check(early.runs.get() == 0 && early.wakes.get() == 0);
        check(never.awaitTermination(0));

        for (int i = 0; i < 50; i++) {
            Fixture f = new Fixture();
            ProcessSession session = new ProcessSession(f);
            check(session.start());
            check(!session.start());
            check(f.entered.await(5, TimeUnit.SECONDS));
            check(!session.awaitTermination(0));
            check(!session.requestStop());
            check(session.state() == ProcessSession.State.ACTIVE);
            check(session.requestStop());
            check(session.requestStop());
            check(session.awaitTermination(5000));
            check(session.exitCode() == 7 && session.failure() == null);
            check(f.runs.get() == 1 && f.wakes.get() == 2);
            check(!session.start());
        }

        ProcessSession failed = new ProcessSession(new ProcessSession.Backend() {
            @Override public int run() { throw new IllegalStateException("fixture"); }
            @Override public boolean requestStop() { return true; }
        });
        check(failed.start());
        check(failed.awaitTermination(5000));
        check(failed.exitCode() == null);
        check(failed.failure() instanceof IllegalStateException);
        check(!failed.start());
    }
}
