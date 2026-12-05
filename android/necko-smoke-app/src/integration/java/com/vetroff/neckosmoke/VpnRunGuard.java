package com.vetroff.neckosmoke;

/** Small, process-local lifecycle gate. No Android or native dependencies. */
final class VpnRunGuard {
    private String state = "starting";
    private String reason = "none";

    synchronized String state() { return state; }
    synchronized String reason() { return reason; }
    synchronized boolean stopping() { return !"none".equals(reason); }

    synchronized boolean markRunning() {
        if (!"starting".equals(state) || stopping()) return false;
        state = "running";
        return true;
    }

    /** First stop wins, including cancellation before native startup. */
    synchronized boolean requestStop(String cause) {
        if (!"starting".equals(state) && !"running".equals(state)) return false;
        if (cause == null || "none".equals(cause) || cause.isEmpty()) {
            throw new IllegalArgumentException("Invalid stop reason");
        }
        reason = cause;
        state = "stopping";
        return true;
    }

    synchronized void finish() {
        state = "stopped";
    }

    static String requiredStop(boolean authorized, boolean sameNetwork,
            boolean nativeRunning, long now, long deadline) {
        if (!authorized) return "permission-revoked";
        if (!sameNetwork) return "network-changed";
        if (!nativeRunning) return "native-engine-stopped";
        if (now >= deadline) return "test-time-limit";
        return null;
    }
}
