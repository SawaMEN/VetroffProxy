package com.vetroff.necko;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import org.mozilla.gecko.util.GeckoBundle;

/** Initial experimental transport configuration. Never log or persist it. */
public final class NeckoTransportConfig {
    private final String host;
    private final int port;
    private final String authorization;
    private final String transport;
    private final int maxConnections;
    private final String token;
    private final NeckoIdentityPolicy identity;

    public NeckoTransportConfig(String host, int port, String username, String password,
            String transport, int maxConnections) {
        this(host, port, username, password, transport, maxConnections, null);
    }

    /** Require the identity-aware bridge and TLS 1.3, even with empty SNI/pin. */
    public NeckoTransportConfig(String host, int port, String username, String password,
            String transport, int maxConnections, String serverName, String spkiPin) {
        this(host, port, username, password, transport, maxConnections,
                new NeckoIdentityPolicy(serverName, spkiPin));
    }

    private NeckoTransportConfig(String host, int port, String username, String password,
            String transport, int maxConnections, NeckoIdentityPolicy identity) {
        if (host == null || host.length() > 253 || host.isEmpty()
                || port < 1 || port > 65535 || !validCredential(username)
                || username.contains(":") || !validCredential(password)
                || (!"h2-connect".equals(transport) && !"h3-connect".equals(transport))
                || maxConnections < 1 || maxConnections > 128) {
            throw new IllegalArgumentException("Invalid transport configuration");
        }
        for (String label : host.split("\\.", -1)) {
            if (!label.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")) {
                throw new IllegalArgumentException("Invalid proxy hostname");
            }
        }
        this.host = host;
        this.port = port;
        this.authorization = "Basic " + Base64.getEncoder().encodeToString(
                (username + ":" + password).getBytes(StandardCharsets.US_ASCII));
        this.transport = transport;
        this.maxConnections = maxConnections;
        this.identity = identity;
        byte[] random = new byte[16];
        new SecureRandom().nextBytes(random);
        StringBuilder encoded = new StringBuilder(32);
        for (byte value : random) {
            encoded.append(Character.forDigit((value >>> 4) & 15, 16));
            encoded.append(Character.forDigit(value & 15, 16));
        }
        token = encoded.toString();
    }

    private static boolean validCredential(String value) {
        return value != null && !value.isEmpty() && value.length() <= 255
                && value.chars().allMatch(c -> c >= 33 && c <= 126);
    }

    /** Local SOCKS5 username is vetroff. Token is secret; never log it. */
    public String ipcToken() {
        return token;
    }

    /** Connection budget shared with the separately owned TUN adapter. */
    public int maxConnections() {
        return maxConnections;
    }

    public int transportSchema() {
        return identity == null ? 1 : 2;
    }

    GeckoBundle toBundle() {
        GeckoBundle data = new GeckoBundle(identity == null ? 7 : 10);
        data.putInt("schema", transportSchema());
        data.putString("proxyHost", host);
        data.putInt("proxyPort", port);
        data.putString("authorization", authorization);
        data.putString("transport", transport);
        data.putInt("maxConnections", maxConnections);
        data.putString("ipcToken", token);
        if (identity != null) {
            data.putString("serverName", identity.serverName);
            data.putString("spkiPin", identity.spkiPin);
            data.putBoolean("requireTls13", true);
        }
        return data;
    }
}
