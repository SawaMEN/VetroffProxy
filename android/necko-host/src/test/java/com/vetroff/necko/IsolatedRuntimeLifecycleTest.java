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
        // A deadline is inclusive and must be applied before interpreting
        // readiness or a terminal reply at the same instant.
        IsolatedRuntimeLifecycle lastReady = start();
        lastReady.observe("ACTIVE", null, false, true, 29999);
        require("runtime-ready".equals(lastReady.state()));
        IsolatedRuntimeLifecycle lateReady = start();
        lateReady.observe("ACTIVE", null, false, true, 30000);
        require("failed".equals(lateReady.state()) && "start_timeout".equals(lateReady.failureReason()));
        require(!lateReady.requestStop(30001) && !lateReady.shutdownConfirmed());
        IsolatedRuntimeLifecycle silentStart = start();
        silentStart.tick(29999);
        require("starting".equals(silentStart.state()));
        silentStart.tick(30000);
        require("failed".equals(silentStart.state()) && "start_timeout".equals(silentStart.failureReason()));
        IsolatedRuntimeLifecycle lastExit = start();
        lastExit.requestStop(1);
        lastExit.observe("TERMINATED", 0, false, false, 10000);
        require("stopped".equals(lastExit.state()) && lastExit.shutdownConfirmed());
        IsolatedRuntimeLifecycle lateExit = start();
        lateExit.requestStop(1);
        lateExit.observe("TERMINATED", 0, false, false, 10001);
        require("failed".equals(lateExit.state()) && "stop_timeout".equals(lateExit.failureReason()));
        require(!lateExit.shutdownConfirmed());
        IsolatedRuntimeLifecycle silentStop = start();
        silentStop.requestStop(1);
        silentStop.tick(10001);
        silentStop.observe("TERMINATED", 0, false, false, 10002);
        require("failed".equals(silentStop.state()) && !silentStop.shutdownConfirmed());
        IsolatedRuntimeLifecycle noStopAfterTimeout = start();
        require(!noStopAfterTimeout.requestStop(30000));
        require("start_timeout".equals(noStopAfterTimeout.failureReason()));
        IsolatedRuntimeLifecycle readinessLost = start();
        readinessLost.observe("ACTIVE", null, false, true, 1);
        readinessLost.observe("ACTIVE", null, false, false, 2);
        readinessLost.observe("ACTIVE", null, false, true, 3);
        require("failed".equals(readinessLost.state()) && "readiness_lost".equals(readinessLost.failureReason()));
        require(!readinessLost.requestStop(4));
        IsolatedRuntimeLifecycle clock = start();
        clock.tick(5);
        clock.observe("ACTIVE", null, false, true, 4);
        require("failed".equals(clock.state()) && "clock_regression".equals(clock.failureReason()));
        IsolatedRuntimeLifecycle stable = start();
        stable.observe("ACTIVE", null, false, true, 1);
        stable.tick(60000);
        require("runtime-ready".equals(stable.state()));
        require(stable.requestStop(60001));
        stable.observe("TERMINATED", 0, false, false, 60002);
        require("stopped".equals(stable.state()) && stable.shutdownConfirmed());
        System.out.println("IsolatedRuntimeLifecycle: 17 scenarios passed");
    }
}
