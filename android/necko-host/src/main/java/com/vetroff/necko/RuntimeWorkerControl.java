package com.vetroff.necko;

import java.util.Objects;
import java.util.function.LongSupplier;

/** One-shot lifecycle controller independent of the native embedding API. */
final class RuntimeWorkerControl<C> {
    interface Owner<C> {
        void start(C context);
        String state();
        void stop();
        boolean shutdownConfirmed();
    }

    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    private static final long DISPATCH_TIMEOUT_MS = 5000;
    private static final long START_TIMEOUT_MS = 35000;
    private static final long STOP_TIMEOUT_MS = 15000;
    private static final long OBSERVE_INTERVAL_MS = 100;
    private final Owner<C> owner;
    private final BoundedDispatch dispatch;
    private final LongSupplier clock;
    private final Sleeper sleeper;
    private C context;
    private boolean attempted;
    private boolean stopAttempted;
    private boolean stopped;

    RuntimeWorkerControl(Owner<C> owner, C context, BoundedDispatch dispatch,
            LongSupplier clock, Sleeper sleeper) {
        this.owner = Objects.requireNonNull(owner);
        this.context = Objects.requireNonNull(context);
        this.dispatch = Objects.requireNonNull(dispatch);
        this.clock = Objects.requireNonNull(clock);
        this.sleeper = Objects.requireNonNull(sleeper);
    }

    private long remaining(long deadline) {
        long left = deadline - clock.getAsLong();
        if (left <= 0) {
            throw new IllegalStateException("Runtime lifecycle deadline exceeded");
        }
        return Math.min(left, DISPATCH_TIMEOUT_MS);
    }

    synchronized void start() throws Exception {
        if (attempted || stopAttempted) {
            throw new IllegalStateException("Runtime worker already used");
        }
        attempted = true;
        C application = context;
        context = null;
        long deadline = clock.getAsLong() + START_TIMEOUT_MS;
        dispatch.call(() -> {
            owner.start(application);
            return null;
        }, remaining(deadline));
        while (true) {
            String state = dispatch.call(owner::state, remaining(deadline));
            if ("runtime-ready".equals(state)) return;
            if (!"starting".equals(state)) {
                throw new IllegalStateException("Runtime startup failed");
            }
            sleeper.sleep(Math.min(OBSERVE_INTERVAL_MS, remaining(deadline)));
        }
    }

    synchronized void stop() throws Exception {
        if (stopped) return;
        if (stopAttempted) {
            throw new IllegalStateException("Runtime shutdown unconfirmed");
        }
        stopAttempted = true;
        context = null;
        if (!attempted) {
            stopped = true;
            return;
        }
        long deadline = clock.getAsLong() + STOP_TIMEOUT_MS;
        dispatch.call(() -> {
            owner.stop();
            return null;
        }, remaining(deadline));
        while (true) {
            boolean confirmed = dispatch.call(owner::shutdownConfirmed, remaining(deadline));
            if (confirmed) {
                stopped = true;
                return;
            }
            sleeper.sleep(Math.min(OBSERVE_INTERVAL_MS, remaining(deadline)));
        }
    }
}
