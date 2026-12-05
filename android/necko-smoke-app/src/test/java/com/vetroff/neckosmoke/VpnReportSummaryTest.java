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
        String complete = measured.replace("traffic:dns53", "traffic:tcp6:tx=0,rx=0\ntraffic:udp6:tx=0,rx=0\ntraffic:dns53");
        String zero = complete.replaceAll("tx=[0-9]+,rx=[0-9]+", "tx=0,rx=0");
        expectEvidence(complete, "relay payload counters recorded");
        expectEvidence(zero, "relay payload counters all zero");
        expectEvidence(measured, "incomplete or invalid relay payload counters");
        expectEvidence(complete + "\ntraffic:tcp4:tx=1,rx=2", "incomplete or invalid relay payload counters");
        expectEvidence(complete + "\ntraffic:unavailable", "incomplete or invalid relay payload counters");
        expectEvidence(complete.replace("tx=123", "tx=9223372036854775808"), "incomplete or invalid relay payload counters");
        expectEvidence(complete.replace("tx=123", "tx=-1"), "incomplete or invalid relay payload counters");
        expectEvidence(null, "not measured");
        String diag = complete.replace("vpn-stop-reason:user", "udp443:attempts=2:rejected=0:open_failed=1:send_failed=0:receive_ended=0:tx=1200:rx=0\nvpn-stop-reason:user");
        if (!VpnReportSummary.cleanLocalVpnExit(diag, true)) throw new AssertionError("UDP diagnostic rejected");
        expectEvidence(diag, "relay payload counters recorded");
        String categorized = diag.replace("vpn-stop-reason:user", "udp443-open:opened=1:capacity=0:timeout=1:rejected=0:ipc_closed=0:other=0\nvpn-stop-reason:user");
        if (!VpnReportSummary.cleanLocalVpnExit(categorized, true)) throw new AssertionError("UDP open categories rejected");
        if (VpnReportSummary.cleanLocalVpnExit(categorized.replace("timeout=1", "timeout=-1"), true)) throw new AssertionError("Malformed open categories accepted");
        if (!VpnReportSummary.cleanLocalVpnExit(complete, true)
                || !VpnReportSummary.cleanLocalVpnExit(zero, true)) {
            throw new AssertionError("Complete traffic snapshots must preserve local lifecycle evidence");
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
        System.out.println("VPN report tests passed");
    }
    private static void expectEvidence(String report, String prefix) {
        if (!VpnReportSummary.trafficEvidence(report).startsWith(prefix)) {
            throw new AssertionError("Unexpected traffic evidence: " + VpnReportSummary.trafficEvidence(report));
        }
    }
}
