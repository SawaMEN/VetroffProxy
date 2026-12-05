package com.vetroff.androidhost;

/** One-shot resource release policy; independent of Android for JVM tests. */
final class SessionCleanup {
    interface Action {
        void run() throws Exception;
    }

    private Action[] actions;
    private volatile String state = "owned";

    SessionCleanup(Action... actions) {
        this.actions = actions.clone();
        for (Action action : this.actions) {
            if (action == null) {
                throw new IllegalArgumentException("Cleanup action required");
            }
        }
    }

    String state() {
        return state;
    }

    // Joining concurrent calls is intentional. Call from a worker only.
    synchronized String close() {
        if (!"owned".equals(state)) {
            return state;
        }
        state = "closing";
        boolean failed = false;
        try {
            for (Action action : actions) {
                try {
                    action.run();
                } catch (Exception | LinkageError failure) {
                    // Continue releasing independently owned resources.
                    // Never propagate credentials or arbitrary native details.
                    failed = true;
                }
            }
            state = failed ? "cleanup-failed" : "closed";
        } finally {
            actions = null;
            if ("closing".equals(state)) {
                state = "cleanup-failed";
            }
        }
        return state;
    }
}
