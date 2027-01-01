package com.vetroff.necko;

import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * Worker-side, one-shot listener control. The caller owns the runtime and
 * must shut it down if a listener operation cannot be confirmed.
 * Listener readiness is not remote health or VPN qualification.
 */
final class ListenerWorkerControl<C> {
    interface Pending<T> {
        T poll(long timeoutMs) throws Throwable;
    }

    interface Owner<C> {
        Pending<Boolean> queryIdentityBridge();
        Pending<StartReply> start(C config);
        Pending<StopReply> stop();
        String checkpoint();
    }

    static final class StartReply {
        final int schema;
        final String state;
        final int port;
        final boolean vpnAvailable;
        final boolean identityConfigured;

        StartReply(int schema, String state, int port, boolean vpnAvailable,
                boolean identityConfigured) {
            this.schema = schema;
            this.state = state;
            this.port = port;
            this.vpnAvailable = vpnAvailable;
            this.identityConfigured = identityConfigured;
        }
    }

    static final class StopReply {
        final int schema;
        final String state;

        StopReply(int schema, String state) {
            this.schema = schema;
            this.state = state;
        }
    }

    private static final long DISPATCH_TIMEOUT_MS = 5000;
    private static final long START_TIMEOUT_MS = 20000;
    private static final long STOP_TIMEOUT_MS = 10000;
    private final Owner<C> host;
    private final LongSupplier clock;
    private final BoundedDispatch dispatch;
    private final ListenerLifecycle lifecycle = new ListenerLifecycle();
    private final Consumer<String> diagnostics;
    private boolean startDispatched;

    ListenerWorkerControl(Owner<C> host, BoundedDispatch dispatch,
            LongSupplier clock, Consumer<String> diagnostics) {
        this.host = Objects.requireNonNull(host);
        this.dispatch = Objects.requireNonNull(dispatch);
        this.clock = Objects.requireNonNull(clock);
        this.diagnostics = Objects.requireNonNull(diagnostics);
    }

    private void report(String label) {
        try {
            diagnostics.accept(label);
        } catch (RuntimeException | LinkageError ignored) {
            // Diagnostics must not change resource ownership.
        }
    }

    private long remaining(long deadline) {
        long left = deadline - clock.getAsLong();
        if (left <= 0) {
            throw new IllegalStateException("Listener deadline exceeded");
        }
        return left;
    }

    /** Start once and validate the native reply. No retry on failure. */
    synchronized void start(C config, int schema) throws Exception {
        Objects.requireNonNull(config);
        lifecycle.begin();
        boolean success = false;
        String phase = "start-dispatch";
        try {
            long deadline = clock.getAsLong() + START_TIMEOUT_MS;
            if (schema == 2) {
                phase = "module-info";
                Pending<Boolean> query = dispatch.call(host::queryIdentityBridge,
                        Math.min(DISPATCH_TIMEOUT_MS, remaining(deadline)));
                if (!Boolean.TRUE.equals(query.poll(remaining(deadline)))) {
                    throw new IllegalStateException("Identity bridge not confirmed");
                }
                report("module-schema2-confirmed");
            }
            phase = "start-dispatch";
            startDispatched = true;
            Pending<StartReply> pending = dispatch.call(
                    () -> host.start(config),
                    Math.min(DISPATCH_TIMEOUT_MS, remaining(deadline)));
            report(host.checkpoint());
            phase = "native-start-reply";
            StartReply reply = pending.poll(remaining(deadline));
            if (reply == null) throw new IllegalStateException("Missing listener reply");
            phase = "start-ack-validation";
            lifecycle.ready(schema, reply.schema, reply.state, reply.port,
                    reply.vpnAvailable, reply.identityConfigured);
            success = true;
        } catch (InterruptedException failure) {
            report("start-interrupted");
            throw failure;
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            report(host.checkpoint());
            report(phase + "-failed");
            throw new IllegalStateException("Listener startup unconfirmed");
        } finally {
            if (!success) lifecycle.fail();
        }
    }

    /** Local listener port; valid only after successful start. */
    synchronized int port() {
        return lifecycle.port();
    }

    synchronized String state() {
        return lifecycle.state();
    }

    /** Confirm exact native stop response, or report terminal ambiguity. */
    synchronized void stop() throws Exception {
        if (!lifecycle.beginStop()) return;
        if (!startDispatched) {
            lifecycle.stopped(1, "stopped");
            return;
        }
        boolean success = false;
        String phase = "stop-dispatch";
        try {
            long deadline = clock.getAsLong() + STOP_TIMEOUT_MS;
            Pending<StopReply> pending = dispatch.call(host::stop,
                    Math.min(DISPATCH_TIMEOUT_MS, remaining(deadline)));
            report(host.checkpoint());
            phase = "native-stop-reply";
            StopReply reply = pending.poll(remaining(deadline));
            if (reply == null) throw new IllegalStateException("Missing listener reply");
            phase = "stop-ack-validation";
            lifecycle.stopped(reply.schema, reply.state);
            success = true;
        } catch (InterruptedException failure) {
            throw failure;
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            report(host.checkpoint());
            report(phase + "-failed");
            throw new IllegalStateException("Listener shutdown unconfirmed");
        } finally {
            if (!success) lifecycle.fail();
        }
    }
}
