package com.vetroff.necko.integration;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;

/** Fixed dual-stack experimental route plan; no DNS name resolution. */
final class VpnRoutePlan {
    static final String IPV4_ADDRESS = "10.77.0.2";
    static final String IPV6_ADDRESS = "fd77:7665:7472::2";
    final int mtu;
    final InetAddress dns4;
    final InetAddress dns6;

    VpnRoutePlan(int mtu, InetAddress dns4, InetAddress dns6) {
        if (mtu < 1280 || mtu > 9000
                || !(dns4 instanceof Inet4Address)
                || !(dns6 instanceof Inet6Address)
                || !usable(dns4) || !usable(dns6)
                || ((Inet6Address) dns6).getScopeId() != 0) {
            throw new IllegalArgumentException("Invalid dual-stack VPN route plan");
        }
        this.mtu = mtu;
        this.dns4 = dns4;
        this.dns6 = dns6;
    }

    private static boolean usable(InetAddress address) {
        return !address.isAnyLocalAddress() && !address.isLoopbackAddress()
                && !address.isLinkLocalAddress() && !address.isMulticastAddress();
    }
}
