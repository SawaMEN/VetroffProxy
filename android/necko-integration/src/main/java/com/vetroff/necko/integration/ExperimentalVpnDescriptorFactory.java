package com.vetroff.necko.integration;

import android.net.VpnService;
import android.os.Build;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import com.vetroff.androidhost.AndroidSessionController;
import java.net.InetAddress;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

/**
 * Experimental descriptor-only adapter for an already authorized foreground
 * VpnService. The caller must own consent, revocation, network changes and
 * the complete session lifetime. No service is launched by this class.
 *
 * The entire application UID is intentionally excluded, not just Gecko
 * sockets. Therefore this is unsuitable for a kill-switch or a production
 * leak-prevention guarantee. Never use it to silently weaken a profile.
 */
public final class ExperimentalVpnDescriptorFactory
        implements AndroidSessionController.DescriptorFactory {
    private final VpnService service;
    private final VpnRoutePlan plan;
    private final BooleanSupplier revoked;
    private final AtomicBoolean attempted = new AtomicBoolean();

    public ExperimentalVpnDescriptorFactory(VpnService service, int mtu,
            InetAddress dns4, InetAddress dns6, BooleanSupplier revoked) {
        this(service, mtu, dns4, dns6, true, revoked);
        if (dns6 == null) throw new IllegalArgumentException("IPv6 DNS required by default factory");
    }

    /** IPv4-only blocks IPv6 for included apps. Explicit dual-stack may use IPv4 DNS only. */
    public ExperimentalVpnDescriptorFactory(VpnService service, int mtu,
            InetAddress dns4, InetAddress dns6, boolean ipv6, BooleanSupplier revoked) {
        this.service = Objects.requireNonNull(service);
        this.plan = new VpnRoutePlan(mtu, dns4, dns6, ipv6);
        this.revoked = Objects.requireNonNull(revoked);
    }

    public int mtu() {
        return plan.mtu;
    }

    private void checkAuthorized() {
        if (Build.VERSION.SDK_INT < 29 || revoked.getAsBoolean()
                || VpnService.prepare(service) != null) {
            throw new IllegalStateException("VPN permission or lifecycle unavailable");
        }
        if (Build.VERSION.SDK_INT >= 29
                && (service.isAlwaysOn() || service.isLockdownEnabled())) {
            throw new IllegalStateException("Always-on and lockdown are unsupported");
        }
    }

    /** Worker-only, one-shot acquisition. The caller owns the returned fd. */
    @Override public ParcelFileDescriptor establish() throws Exception {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw new IllegalStateException("VPN descriptor requires a worker");
        }
        if (!attempted.compareAndSet(false, true)) {
            throw new IllegalStateException("VPN descriptor already attempted");
        }
        checkAuthorized();
        VpnService.Builder builder = service.new Builder()
                .setSession("Vetroff experimental")
                .setMtu(plan.mtu)
                .setBlocking(false)
                .addAddress(VpnRoutePlan.IPV4_ADDRESS, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(plan.dns4)
                .addDisallowedApplication(service.getPackageName());
        if (plan.ipv6) {
            builder.addAddress(VpnRoutePlan.IPV6_ADDRESS, 128)
                    .addRoute("::", 0);
            if (plan.dns6 != null) builder.addDnsServer(plan.dns6);
        }
        // No allowBypass, allowFamily, or automatic fallback.
        checkAuthorized();
        ParcelFileDescriptor descriptor = builder.establish();
        if (descriptor == null) {
            throw new IllegalStateException("VPN descriptor unavailable");
        }
        boolean transferred = false;
        try {
            checkAuthorized();
            transferred = true;
            return descriptor;
        } finally {
            if (!transferred) descriptor.close();
        }
    }
}
