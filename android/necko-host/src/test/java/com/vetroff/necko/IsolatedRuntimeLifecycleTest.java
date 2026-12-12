package com.vetroff.necko;

public final class IsolatedRuntimeLifecycleTest {
    private static void require(boolean value) {
        if (!value) throw new AssertionError("isolated lifecycle");
    }
    private static IsolatedRuntimeLifecycle start() {
        IsolatedRuntimeLifecycle s = new IsolatedRuntimeLifecycle();
        s.start(0);
        return s;
    }
    public static void main(String[] args) {
        IsolatedRuntimeLifecycle normal = start();
        normal.observe("ACTIVE", null, false, false, 1);
        require("starting".equals(normal.state()));
        normal.observe("ACTIVE", null, false, true, 2);
        require("runtime-ready".equals(normal.state()));
        require(normal.requestStop(3) && !normal.requestStop(4));
        normal.observe("STOP_REQUESTED", null, false, false, 5);
        require("stopping".equals(normal.state()) && !normal.shutdownConfirmed());
        normal.observe("TERMINATED", 0, false, false, 6);
        require("stopped".equals(normal.state()) && normal.shutdownConfirmed());
        normal.observe("ACTIVE", null, false, true, 7);
        require("stopped".equals(normal.state()));
        IsolatedRuntimeLifecycle lost = start();
        lost.observe("ACTIVE", null, false, true, 1);
        lost.requestStop(2);
        lost.disconnected();
        lost.observe("TERMINATED", 0, false, false, 3);
        require("failed".equals(lost.state()) && !lost.shutdownConfirmed());
        IsolatedRuntimeLifecycle bad = start();
        bad.requestStop(1);
        bad.observe("TERMINATED", 4, false, false, 2);
        require("failed".equals(bad.state()) && !bad.shutdownConfirmed());
        IsolatedRuntimeLifecycle unexpected = start();
        unexpected.observe("TERMINATED", 0, false, false, 1);
        require("failed".equals(unexpected.state()));
        IsolatedRuntimeLifecycle timeout = start();
        timeout.observe("ACTIVE", null, false, false, 30000);
        require("failed".equals(timeout.state()) && !timeout.shutdownConfirmed());
        IsolatedRuntimeLifecycle stopTimeout = start();
        stopTimeout.requestStop(1);
        stopTimeout.observe("STOP_REQUESTED", null, false, false, 10001);
        require("failed".equals(stopTimeout.state()) && !stopTimeout.shutdownConfirmed());
        IsolatedRuntimeLifecycle invalid = start();
        invalid.observe("STOP_REQUESTED", null, false, false, 1);
        require("failed".equals(invalid.state()) && !invalid.shutdownConfirmed());
        System.out.println("IsolatedRuntimeLifecycle: seven scenarios passed");
    }
}
