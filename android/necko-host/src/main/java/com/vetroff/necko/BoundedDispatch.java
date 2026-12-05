package com.vetroff.necko;

import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Bounded worker-to-owner dispatch without interrupting native owner code. */
final class BoundedDispatch {
    interface Poster {
        boolean post(Runnable action);
    }

    private final Poster poster;

    BoundedDispatch(Poster poster) {
        this.poster = poster;
    }

    <T> T call(Callable<T> action, long timeoutMs) throws Exception {
        if (timeoutMs <= 0) {
            throw new IllegalArgumentException("Invalid dispatch timeout");
        }
        FutureTask<T> task = new FutureTask<>(action);
        try {
            if (!poster.post(task)) {
                throw new IllegalStateException("Owner dispatch unavailable");
            }
            return task.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (ExecutionException failure) {
            Throwable cause = failure.getCause();
            if (cause instanceof VirtualMachineError) throw (VirtualMachineError) cause;
            if (cause instanceof ThreadDeath) throw (ThreadDeath) cause;
            throw new IllegalStateException("Owner operation failed");
        } catch (TimeoutException failure) {
            throw new IllegalStateException("Owner operation timed out; completion unconfirmed");
        } finally {
            // Prevent an unstarted task from running after timeout. A task
            // already executing cannot be forcibly stopped or presumed undone.
            task.cancel(false);
        }
    }
}
