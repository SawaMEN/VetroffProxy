package com.vetroff.neckosmoke;

/** Strict evidence classifier: clean local VPN lifecycle is not traffic proof. */
final class VpnReportSummary {
    private static final String START =
            "runtime:starting\nruntime:started\nlistener:starting\nlistener:started\n"
            + "descriptor:starting\ndescriptor:started\ntun:starting\ntun:started\n"
            + "start-result:running\nvpn:running\n";
    private static final String STOP =
            "\nstop-requested\ntun:stopping\ntun:stopped\n"
            + "descriptor:stopping\ndescriptor:stopped\nlistener:stopping\nlistener:stopped\n"
            + "runtime:stopping";

    static String trafficEvidence(String report) {
        if (report != null && java.util.regex.Pattern.compile(
                "(?m)^traffic:(tcp4|tcp6|udp4|udp6|dns53):tx=[0-9]+,rx=[0-9]+$")
                .matcher(report).find()) {
            return "relay payload counters recorded; DNS correctness and leaks unqualified";
        }
        return "not measured";
    }

    static boolean cleanLocalVpnExit(String report, boolean normalExit) {
        if (!normalExit || report == null
                || !report.contains("\nprobe-mode:system-vpn\n")
                || !report.contains("\ntransport-schema:2\n")
                || !report.contains("\nremote-probe:tcp-https-ok\n")) return false;
        String cleaned = report.replaceAll("(?m)^(listener-detail|remote-probe):[a-z0-9-]+\\n", "");
        cleaned = cleaned.replaceAll("(?m)^traffic:(?:(?:tcp4|tcp6|udp4|udp6|dns53):tx=[0-9]+,rx=[0-9]+|unavailable)\\n", "");
        int start = cleaned.indexOf("\n" + START);
        if (start < 0) return false;
        String tail = cleaned.substring(start + 1 + START.length());
        return tail.matches("vpn-stop-reason:(user|test-time-limit|network-changed|permission-revoked|native-engine-stopped|service-destroyed|notification-failed|interrupted)"
                + java.util.regex.Pattern.quote(STOP));
    }
}
