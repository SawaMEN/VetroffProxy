package com.vetroff.neckosmoke;

public final class VpnRunGuardTest {
    private static void expect(boolean ok) {
        if (!ok) throw new AssertionError("Unexpected VPN lifecycle decision");
    }

    public static void main(String[] args) throws Exception {
        VpnRunGuard beforeStart = new VpnRunGuard();
        expect(beforeStart.requestStop("user"));
        expect(!beforeStart.markRunning());
        expect(!beforeStart.requestStop("network-changed"));
        expect("user".equals(beforeStart.reason()));
        beforeStart.finish();
        expect("stopped".equals(beforeStart.state()));
        expect(!beforeStart.markRunning());
        expect(!beforeStart.requestStop("permission-revoked"));

        VpnRunGuard running = new VpnRunGuard();
        expect(running.markRunning());
        expect(!running.markRunning());
        expect(running.requestStop("permission-revoked"));
        expect(!running.requestStop("user"));
        expect(running.stopping());

        expect(VpnRunGuard.requiredStop(true, true, true, 9, 10) == null);
        expect("test-time-limit".equals(VpnRunGuard.requiredStop(true, true, true, 10, 10)));
        expect("native-engine-stopped".equals(VpnRunGuard.requiredStop(true, true, false, 9, 10)));
        expect("network-changed".equals(VpnRunGuard.requiredStop(true, false, true, 9, 10)));
        expect("permission-revoked".equals(VpnRunGuard.requiredStop(false, false, false, 10, 10)));

        // Race cancellation against publication of running. Stop must win
        // eventually, and running must never resurrect after a stop.
        for (int i = 0; i < 100; i++) {
            VpnRunGuard race = new VpnRunGuard();
            Thread worker = new Thread(race::markRunning);
            worker.start();
            expect(race.requestStop("user"));
            worker.join();
            expect("stopping".equals(race.state()));
            expect(!race.markRunning());
        }
        System.out.println("VPN run guard tests passed (100 concurrent trials)");
    }
}
