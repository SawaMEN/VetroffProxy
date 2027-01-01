package com.vetroff.necko.integration;

import java.net.InetAddress;

public final class VpnRoutePlanTest {
    private static void reject(Runnable test) {
        try {
            test.run();
            throw new AssertionError("Invalid route plan accepted");
        } catch (IllegalArgumentException expected) {
            // Fixed configuration failure.
        }
    }

    public static void main(String[] args) throws Exception {
        InetAddress v4 = InetAddress.getByAddress(new byte[] {1, 1, 1, 1});
        InetAddress v6 = InetAddress.getByAddress(new byte[] {
                0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0x88, (byte) 0x88});
        InetAddress any = InetAddress.getByAddress(new byte[4]);
        InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        InetAddress multicast = InetAddress.getByAddress(new byte[] {(byte) 224, 0, 0, 1});
        VpnRoutePlan plan = new VpnRoutePlan(1500, v4, v6);
        if (plan.mtu != 1500 || plan.dns4 != v4 || plan.dns6 != v6) {
            throw new AssertionError("Route plan changed");
        }
        new VpnRoutePlan(1280, v4, v6);
        new VpnRoutePlan(9000, v4, v6);
        reject(() -> new VpnRoutePlan(1279, v4, v6));
        reject(() -> new VpnRoutePlan(9001, v4, v6));
        reject(() -> new VpnRoutePlan(1500, v6, v4));
        reject(() -> new VpnRoutePlan(1500, v4, null));
        reject(() -> new VpnRoutePlan(1500, any, v6));
        reject(() -> new VpnRoutePlan(1500, loopback, v6));
        reject(() -> new VpnRoutePlan(1500, multicast, v6));
        VpnRoutePlan v4Only = new VpnRoutePlan(1500, v4, null, false);
        if (v4Only.ipv6 || v4Only.dns6 != null || !plan.ipv6) {
            throw new AssertionError("Wrong address family policy");
        }
        reject(() -> new VpnRoutePlan(1500, v4, v6, false));
        VpnRoutePlan dualWithV4Dns = new VpnRoutePlan(1500, v4, null, true);
        if (!dualWithV4Dns.ipv6 || dualWithV4Dns.dns6 != null || dualWithV4Dns.dns4 != v4) {
            throw new AssertionError("IPv4 DNS must not disable explicit IPv6 routes");
        }
        reject(() -> new VpnRoutePlan(1500, v4, v4, true));
        reject(() -> new VpnRoutePlan(1500, v6, null, false));
        InetAddress rfc1918 = InetAddress.getByAddress(new byte[] {(byte) 192, (byte) 168, 1, 1});
        InetAddress cgnat = InetAddress.getByAddress(new byte[] {100, 64, 0, 1});
        InetAddress broadcast = InetAddress.getByAddress(new byte[] {(byte) 255, (byte) 255, (byte) 255, (byte) 255});
        InetAddress ula = InetAddress.getByAddress(new byte[] {
                (byte) 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
        reject(() -> new VpnRoutePlan(1500, rfc1918, v6));
        reject(() -> new VpnRoutePlan(1500, cgnat, v6));
        reject(() -> new VpnRoutePlan(1500, broadcast, v6));
        reject(() -> new VpnRoutePlan(1500, v4, ula));
        System.out.println("VPN route plan tests passed (19 cases)");
    }
}
