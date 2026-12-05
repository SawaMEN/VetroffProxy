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

    private static final java.util.regex.Pattern COUNTER = java.util.regex.Pattern.compile(
            "traffic:(tcp4|tcp6|udp4|udp6|dns53):tx=([0-9]+),rx=([0-9]+)");
    private static final String LIMITATION = "; DNS correctness and leaks unqualified";

    static String trafficEvidence(String report) {
        if (report == null) return "not measured";
        java.util.Set<String> seen = new java.util.HashSet<>();
        boolean nonzero = false;
        boolean invalid = false;
        boolean unavailable = false;
        for (String line : report.split("\\n")) {
            if (!line.startsWith("traffic:")) continue;
            if ("traffic:unavailable".equals(line)) {
                unavailable = true;
                continue;
            }
            java.util.regex.Matcher match = COUNTER.matcher(line);
            if (!match.matches() || !seen.add(match.group(1))) {
                invalid = true;
                continue;
            }
            try {
                long tx = Long.parseLong(match.group(2));
                long rx = Long.parseLong(match.group(3));
                nonzero |= tx != 0 || rx != 0;
            } catch (NumberFormatException failure) {
                invalid = true;
            }
        }
        if (seen.isEmpty() && !invalid) return "not measured";
        if (invalid || unavailable || seen.size() != 5) {
            return "incomplete or invalid relay payload counters" + LIMITATION;
        }
        return (nonzero ? "relay payload counters recorded" : "relay payload counters all zero") + LIMITATION;
    }

    static boolean cleanLocalVpnExit(String report, boolean normalExit) {
        if (!normalExit || report == null
                || !report.contains("\nprobe-mode:system-vpn\n")
                || !report.contains("\ntransport-schema:2\n")
                || !report.contains("\nremote-probe:tcp-https-ok\n")) return false;
        String cleaned = report.replaceAll("(?m)^(listener-detail|remote-probe):[a-z0-9-]+\\n", "");
        cleaned = cleaned.replaceAll("(?m)^traffic:(?:(?:tcp4|tcp6|udp4|udp6|dns53):tx=[0-9]+,rx=[0-9]+|unavailable)\\n", "");
        cleaned = cleaned.replaceAll("(?m)^udp443:(?:unavailable|attempts=[0-9]+:rejected=[0-9]+:open_failed=[0-9]+:send_failed=[0-9]+:receive_ended=[0-9]+:tx=[0-9]+:rx=[0-9]+)\\n", "");
        cleaned = cleaned.replaceAll("(?m)^udp443-open:(?:unavailable|opened=[0-9]+:capacity=[0-9]+:timeout=[0-9]+:rejected=[0-9]+:ipc_closed=[0-9]+:other=[0-9]+)\\n", "");
        int start = cleaned.indexOf("\n" + START);
        if (start < 0) return false;
        String tail = cleaned.substring(start + 1 + START.length());
        return tail.matches("vpn-stop-reason:(user|test-time-limit|network-changed|permission-revoked|native-engine-stopped|service-destroyed|notification-failed|interrupted)"
                + java.util.regex.Pattern.quote(STOP));
    }
}
