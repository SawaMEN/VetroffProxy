package org.vetroff.necko.bootstrap;

/**
 * Private one-attempt process lifecycle. ACTIVE means the worker has been
 * started, not that Gecko or networking is ready. A future Android service
 * owns this controller in its dedicated process and supplies the backend.
 */
public final class ProcessSession {
    public enum State { NEW, ACTIVE, STOP_REQUESTED, TERMINATED }
    public interface Backend {
        // Blocking call on the prepared owner thread; no restart.
        int run() throws Exception;
        // Nonblocking, thread-safe, safe before run() begins and after it ends.
        // Return false when the wake failed and the caller may retry.
        boolean requestStop();
    }
    private final Backend backend;
    private State state = State.NEW;
    private Integer exitCode;
    private Throwable failure;

    public ProcessSession(Backend backend) {
        this.backend = java.util.Objects.requireNonNull(backend);
    }
    public synchronized State state() { return state; }
    public synchronized Integer exitCode() { return exitCode; }
    public synchronized Throwable failure() { return failure; }

    public synchronized boolean start() {
        if (state != State.NEW) return false;
        state = State.ACTIVE;
        try {
            new Thread(this::run, "VetroffNeckoOwner").start();
            return true;
        } catch (RuntimeException | Error ex) {
            failure = ex;
            state = State.TERMINATED;
            notifyAll();
            throw ex;
        }
    }

    private void run() {
        Integer result = null;
        Throwable error = null;
        try {
            result = backend.run();
        } catch (Throwable ex) {
            error = ex;
        } finally {
            synchronized (this) {
                exitCode = result;
                failure = error;
                state = State.TERMINATED;
                notifyAll();
            }
        }
        // Do not swallow VM-level errors.
        if (error instanceof Error) throw (Error) error;
    }

    public synchronized boolean requestStop() {
        if (state == State.TERMINATED || state == State.STOP_REQUESTED) {
            return true;
        }
        if (state == State.NEW) {
            state = State.TERMINATED;
            notifyAll();
            return true;
        }
        if (!backend.requestStop()) return false;
        state = State.STOP_REQUESTED;
        return true;
    }

    /** Bounded wait for diagnostics only; never call from Android's UI thread. */
    public synchronized boolean awaitTermination(long timeoutMillis)
            throws InterruptedException {
        if (timeoutMillis < 0) throw new IllegalArgumentException("negative timeout");
        long start = System.nanoTime();
        long budget = java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (state != State.TERMINATED) {
            long remaining = budget - (System.nanoTime() - start);
            if (remaining <= 0) return false;
            java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this, remaining);
        }
        return true;
    }
}
