package com.vetroff.necko.integration;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;

/** Explicit IPv4-only or dual-stack experimental route plan. */
final class VpnRoutePlan {
    static final String IPV4_ADDRESS = "10.77.0.2";
    static final String IPV6_ADDRESS = "fd77:7665:7472::2";
    final int mtu;
    final InetAddress dns4;
    final InetAddress dns6;
    final boolean ipv6;

    VpnRoutePlan(int mtu, InetAddress dns4, InetAddress dns6) {
        this(mtu, dns4, dns6, true);
        if (dns6 == null) throw new IllegalArgumentException("IPv6 DNS required by default plan");
    }

    VpnRoutePlan(int mtu, InetAddress dns4, InetAddress dns6, boolean ipv6) {
        if (mtu < 1280 || mtu > 9000
                || !(dns4 instanceof Inet4Address)
                || !usable(dns4)
                || (ipv6 && dns6 != null && (!(dns6 instanceof Inet6Address) || !usable(dns6)
                    || ((Inet6Address) dns6).getScopeId() != 0))
                || (!ipv6 && dns6 != null)) {
            throw new IllegalArgumentException("Invalid VPN route plan");
        }
        this.mtu = mtu;
        this.dns4 = dns4;
        this.dns6 = dns6;
        this.ipv6 = ipv6;
    }

    private static boolean usable(InetAddress address) {
        return !address.isAnyLocalAddress() && !address.isLoopbackAddress()
                && !address.isLinkLocalAddress() && !address.isMulticastAddress();
    }
}
