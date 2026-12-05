package com.vetroff.necko;

/** One-shot listener reply and ownership policy, independent of Gecko. */
final class ListenerLifecycle {
    private String state = "idle";
    private int port;
    private boolean stopAttempted;

    void begin() {
        if (!"idle".equals(state)) {
            throw new IllegalStateException("Listener already used");
        }
        state = "starting";
    }

    void ready(int schema, String result, int candidate, boolean vpnAvailable) {
        ready(1, schema, result, candidate, vpnAvailable, false);
    }

    void ready(int expectedSchema, int schema, String result, int candidate,
            boolean vpnAvailable, boolean identityConfigured) {
        if (!"starting".equals(state) || (expectedSchema != 1 && expectedSchema != 2)
                || schema != expectedSchema || (expectedSchema == 2 && !identityConfigured)
                || !"listener-ready".equals(result) || candidate < 1
                || candidate > 65535 || vpnAvailable) {
            fail();
            throw new IllegalStateException("Listener startup unconfirmed");
        }
        port = candidate;
        state = "listener-ready";
    }

    void fail() {
        port = 0;
        state = "failed";
    }

    boolean beginStop() {
        if ("stopped".equals(state)) return false;
        if ("idle".equals(state)) {
            state = "stopped";
            return false;
        }
        if (stopAttempted) {
            throw new IllegalStateException("Listener shutdown unconfirmed");
        }
        stopAttempted = true;
        port = 0;
        state = "stopping";
        return true;
    }

    void stopped(int schema, String result) {
        if (!"stopping".equals(state) || schema != 1 || !"stopped".equals(result)) {
            fail();
            throw new IllegalStateException("Listener shutdown unconfirmed");
        }
        state = "stopped";
    }

    int port() {
        if (!"listener-ready".equals(state)) {
            throw new IllegalStateException("Listener not ready");
        }
        return port;
    }

    String state() {
        return state;
    }
}
