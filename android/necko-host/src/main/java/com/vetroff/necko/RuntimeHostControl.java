package com.vetroff.necko;

import java.util.Objects;
import java.util.function.LongSupplier;

/** Owner-thread runtime policy, independent of the native embedding library. */
final class RuntimeHostControl<C> {
    interface Engine<C> {
        void start(C context, Runnable shutdown);
        boolean exists();
        boolean running();
        boolean terminal();
        void stop();
    }

    interface Scheduler {
        void cancel(Runnable action);
        void postDelayed(Runnable action, long delayMs);
    }

    private static final long POLL_MS = 250;
    private final Engine<C> engine;
    private final Scheduler scheduler;
    private final LongSupplier clock;
    private final Runnable requireOwner;
    private final RuntimeLifecycle lifecycle = new RuntimeLifecycle();
    private boolean shutdownRequested;
    private final Runnable tick = this::observeTransition;

    RuntimeHostControl(Engine<C> engine, Scheduler scheduler, LongSupplier clock,
            Runnable requireOwner) {
        this.engine = Objects.requireNonNull(engine);
        this.scheduler = Objects.requireNonNull(scheduler);
        this.clock = Objects.requireNonNull(clock);
        this.requireOwner = Objects.requireNonNull(requireOwner);
    }

    private void observeTransition() {
        requireOwner.run();
        try {
            state();
        } catch (RuntimeException | LinkageError failure) {
            lifecycle.fail();
            requestFailureCleanup();
        }
        schedule();
    }

    private void schedule() {
        scheduler.cancel(tick);
        if (lifecycle.needsMonitoring()) scheduler.postDelayed(tick, POLL_MS);
    }

    private void requestFailureCleanup() {
        if (engine.exists() && !shutdownRequested) {
            try {
                stop();
            } catch (IllegalStateException failure) {
                // Never retry ambiguous native shutdown.
            }
        }
    }

    void start(C context) {
        requireOwner.run();
        lifecycle.start(clock.getAsLong());
        try {
            engine.start(context, this::onShutdown);
            schedule();
        } catch (RuntimeException | LinkageError failure) {
            lifecycle.fail();
            if (!engine.exists()) {
                lifecycle.shutdown();
            } else {
                requestFailureCleanup();
            }
            schedule();
            throw new IllegalStateException("Gecko runtime initialization failed");
        }
    }

    private void onShutdown() {
        requireOwner.run();
        lifecycle.shutdown();
        schedule();
    }

    String state() {
        requireOwner.run();
        if ("idle".equals(lifecycle.state())) return "idle";
        lifecycle.observe(engine.running(), engine.terminal(), clock.getAsLong());
        if ("failed".equals(lifecycle.state())) requestFailureCleanup();
        if (!lifecycle.needsMonitoring()) scheduler.cancel(tick);
        return lifecycle.state();
    }

    void stop() {
        requireOwner.run();
        if (!engine.exists() || shutdownRequested
                || !lifecycle.requestStop(clock.getAsLong())) return;
        shutdownRequested = true;
        try {
            engine.stop();
        } catch (RuntimeException | LinkageError failure) {
            lifecycle.fail();
            throw new IllegalStateException("Gecko runtime shutdown failed");
        } finally {
            schedule();
        }
    }

    boolean shutdownConfirmed() {
        requireOwner.run();
        return !engine.exists() && lifecycle.shutdownConfirmed();
    }
}
