package com.vetroff.necko;

import java.util.Base64;
import java.util.Locale;

/** Canonical identity inputs for the versioned Android transport bridge. */
final class NeckoIdentityPolicy {
    final String serverName;
    final String spkiPin;

    NeckoIdentityPolicy(String serverName, String spkiPin) {
        if (serverName == null || spkiPin == null) {
            throw new IllegalArgumentException("Invalid TLS identity policy");
        }
        String name = serverName.toLowerCase(Locale.ROOT);
        if (!name.isEmpty()) {
            if (name.length() > 253 || name.matches("[0-9.]+")) {
                throw new IllegalArgumentException("Invalid TLS server name");
            }
            for (String label : name.split("\\.", -1)) {
                if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) {
                    throw new IllegalArgumentException("Invalid TLS server name");
                }
            }
        }
        if (!spkiPin.isEmpty()) {
            if (!spkiPin.matches("sha256/[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")) {
                throw new IllegalArgumentException("Invalid TLS public key pin");
            }
            byte[] digest = Base64.getDecoder().decode(spkiPin.substring(7));
            if (digest.length != 32 || !("sha256/" + Base64.getEncoder()
                    .encodeToString(digest)).equals(spkiPin)) {
                throw new IllegalArgumentException("Invalid TLS public key pin");
            }
        }
        this.serverName = name;
        this.spkiPin = spkiPin;
    }
}
