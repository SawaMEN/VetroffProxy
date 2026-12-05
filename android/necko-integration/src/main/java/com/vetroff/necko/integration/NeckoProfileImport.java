package com.vetroff.necko.integration;

import com.vetroff.androidtun.Androidtun;
import com.vetroff.androidtun.NeckoProfile;
import com.vetroff.necko.NeckoTransportConfig;

/** Strict in-memory link conversion. Does not start a listener or VPN. */
public final class NeckoProfileImport {
    private NeckoProfileImport() {}

    public static NeckoTransportConfig decode(String link, int maxConnections) {
        try {
            NeckoProfile profile = Androidtun.decodeNeckoProfile(link);
            return new NeckoTransportConfig(profile.host(), profile.port(),
                    profile.username(), profile.password(), profile.transport(),
                    maxConnections, profile.serverName(), profile.pin());
        } catch (Exception | LinkageError failure) {
            // Neither native parser errors nor input values enter UI/logs.
            throw new IllegalArgumentException("Invalid or unsupported Necko profile");
        }
    }
}
