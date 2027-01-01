package com.vetroff.consumer;

import com.vetroff.androidsdk.Androidsdk;
import com.vetroff.androidsdk.Session;

/**
 * External Java consumer compilation fixture. Never executed on a desktop JVM:
 * the AAR's native library is Android ARM64 only.
 */
public final class ModuleApiSmoke {
    private ModuleApiSmoke() {}

    public static byte[] protectedQr(String link, android.net.VpnService vpn) throws Exception {
        Androidsdk.validateLink(link);
        Session session = Androidsdk.newProtectedSession(link, fd -> vpn.protect(fd));
        try {
            return Androidsdk.linkQRCodePNG(link);
        } finally {
            session.stop();
        }
    }

    public static String congestion(String link, String tcp, String quic, android.net.VpnService vpn) throws Exception {
        String catalog = Androidsdk.congestionProfilesJSON("ru");
        Session session = Androidsdk.newProtectedSessionWithCongestion(link, tcp, quic, fd -> vpn.protect(fd));
        try {
            return catalog + session.statusJSON();
        } finally {
            session.stop();
        }
    }

    public static String legacy(String link) throws Exception {
        Session session = Androidsdk.newSession(link);
        try {
            long port = session.startSOCKS();
            session.notifyNetworkChange();
            return port + ":" + session.statusJSON() + ":" + session.lastError() + ":" + session.lifecycleJSON();
        } finally {
            session.stop();
        }
    }

    public static String versioned(String link) throws Exception {
        String metadata = Androidsdk.moduleInfoJSON();
        Androidsdk.checkCompatibility(1, 1, "vetroff-draft-0");
        Session session = Androidsdk.newCompatibleSession(link, 1, 1, "vetroff-draft-0");
        try {
            return metadata + ":" + session.statusJSON();
        } finally {
            session.stop();
        }
    }

    public static String fallback(String link) throws Exception {
        Session session = Androidsdk.newCompatibleSessionWithH2Fallback(
            link, 1, 1, "vetroff-draft-0", 64, 2000);
        try {
            session.notifyNetworkChange();
            return session.statusJSON();
        } finally {
            session.stop();
        }
    }

    public static String budgeted(String link) throws Exception {
        Session session = Androidsdk.newCompatibleSessionWithLimit(
            link, 1, 1, "vetroff-draft-0", 32);
        try {
            return session.statusJSON();
        } finally {
            session.stop();
        }
    }
}
