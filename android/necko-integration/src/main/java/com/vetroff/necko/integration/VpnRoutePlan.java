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
        if (address.isAnyLocalAddress() || address.isLoopbackAddress()
                || address.isLinkLocalAddress() || address.isMulticastAddress()
                || address.isSiteLocalAddress()) {
            return false;
        }
        byte[] raw = address.getAddress();
        if (raw.length == 4) {
            int b0 = raw[0] & 0xff;
            int b1 = raw[1] & 0xff;
            // Reject 0.0.0.0/8, CGNAT 100.64.0.0/10, and reserved/broadcast 240.0.0.0/4.
            if (b0 == 0 || (b0 == 100 && (b1 & 0xc0) == 64) || (b0 & 0xf0) == 0xf0) {
                return false;
            }
            return true;
        }
        if (raw.length == 16) {
            int b0 = raw[0] & 0xff;
            // Reject IPv6 ULA fc00::/7.
            if ((b0 & 0xfe) == 0xfc) {
                return false;
            }
            // Reject IPv4-mapped ::ffff:0:0/96.
            boolean v4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (raw[i] != 0) {
                    v4Mapped = false;
                    break;
                }
            }
            if (v4Mapped && (raw[10] & 0xff) == 0xff && (raw[11] & 0xff) == 0xff) {
                return false;
            }
            return true;
        }
        return false;
    }
}
