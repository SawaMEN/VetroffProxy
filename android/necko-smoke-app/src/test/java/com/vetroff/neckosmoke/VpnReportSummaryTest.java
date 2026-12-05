package com.vetroff.neckosmoke;

public final class VpnReportSummaryTest {
    private static final String REPORT = "Integration 0.11\nprobe-mode:system-vpn\ntransport-schema:2\n"
            + "runtime:starting\nruntime:started\nlistener:starting\n"
            + "listener-detail:module-schema2-confirmed\nremote-probe:starting\nremote-probe:tcp-https-ok\n"
            + "listener:started\ndescriptor:starting\ndescriptor:started\ntun:starting\ntun:started\n"
            + "start-result:running\nvpn:running\nvpn-stop-reason:user\nstop-requested\n"
            + "tun:stopping\ntun:stopped\ndescriptor:stopping\ndescriptor:stopped\n"
            + "listener:stopping\nlistener-detail:native-stop-dispatched\nlistener:stopped\nruntime:stopping";

    public static void main(String[] args) {
        if (!VpnReportSummary.cleanLocalVpnExit(REPORT, true)) throw new AssertionError("Valid lifecycle rejected");
        String measured = REPORT.replace("vpn-stop-reason:user",
                "traffic:tcp4:tx=123,rx=456\ntraffic:udp4:tx=12,rx=34\ntraffic:dns53:tx=12,rx=34\nvpn-stop-reason:user");
        if (!"not measured".equals(VpnReportSummary.trafficEvidence(REPORT))
                || "not measured".equals(VpnReportSummary.trafficEvidence(measured))
                || !"not measured".equals(VpnReportSummary.trafficEvidence("traffic:unavailable"))) {
            throw new AssertionError("Wrong traffic evidence summary");
        }
        if (!VpnReportSummary.cleanLocalVpnExit(measured, true)) throw new AssertionError("Traffic summary rejected");
        if (VpnReportSummary.cleanLocalVpnExit(measured.replace("tx=123", "tx=-1"), true)) {
            throw new AssertionError("Malformed traffic summary accepted");
        }
        if (VpnReportSummary.cleanLocalVpnExit(REPORT, false)) throw new AssertionError("Abnormal exit accepted");
        for (String invalid : new String[]{
                REPORT.replace("system-vpn", "remote-https"),
                REPORT.replace("transport-schema:2", "transport-schema:1"),
                REPORT.replace("tcp-https-ok", "target-tls-failed"),
                REPORT.replace("vpn:running\n", ""),
                REPORT.replace("vpn-stop-reason:user", "vpn-stop-reason:none"),
                REPORT.replace("tun:stopped", "tun:stop-failed"),
                REPORT.replace("descriptor:stopped", "descriptor:stop-failed"),
                REPORT.replace("listener:stopped", "listener:stop-failed"),
                REPORT.replace("runtime:stopping", ""),
                REPORT + "\nunknown"
        }) {
            if (VpnReportSummary.cleanLocalVpnExit(invalid, true)) throw new AssertionError("Invalid lifecycle accepted");
        }
        System.out.println("VPN report tests passed (17 cases)");
    }
}
