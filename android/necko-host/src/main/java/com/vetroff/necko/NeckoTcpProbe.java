package com.vetroff.necko;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** One authenticated loopback SOCKS CONNECT followed by a verified TLS handshake. */
public final class NeckoTcpProbe {
    private NeckoTcpProbe() {}

    public static boolean validTarget(String host) {
        if (host == null || host.length() > 253 || host.indexOf('.') < 0) return false;
        for (String label : host.split("\\.", -1)) {
            if (!label.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")) return false;
        }
        // Require a DNS name for HTTPS identity verification.
        return host.substring(host.lastIndexOf('.') + 1).matches("[A-Za-z][A-Za-z0-9-]*");
    }

    /** Fixed status only, no target, token, or exception text in output. */
    public static String run(int port, String token, String target) {
        if (port < 1 || port > 65535 || token == null || !token.matches("[0-9a-f]{32}")
                || !validTarget(target)) {
            return "invalid-probe-configuration";
        }
        ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
        String phase = "loopback";
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            timer.schedule(() -> {
                try { socket.close(); } catch (IOException ignored) {}
            }, 25, TimeUnit.SECONDS);
            socket.connect(new InetSocketAddress("127.0.0.1", port), 3000);
            socket.setSoTimeout(18000);
            DataInputStream input = new DataInputStream(socket.getInputStream());
            OutputStream output = socket.getOutputStream();
            phase = "socks-auth";
            output.write(new byte[]{5, 1, 2});
            output.flush();
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 2) {
                return "socks-method-rejected";
            }
            byte[] user = "vetroff".getBytes(StandardCharsets.US_ASCII);
            byte[] password = token.getBytes(StandardCharsets.US_ASCII);
            output.write(new byte[]{1, (byte) user.length});
            output.write(user);
            output.write(password.length);
            output.write(password);
            output.flush();
            if (input.readUnsignedByte() != 1 || input.readUnsignedByte() != 0) {
                return "socks-auth-rejected";
            }
            phase = "connect";
            byte[] host = target.getBytes(StandardCharsets.US_ASCII);
            output.write(new byte[]{5, 1, 0, 3, (byte) host.length});
            output.write(host);
            output.write(new byte[]{1, (byte) 187});
            output.flush();
            if (input.readUnsignedByte() != 5) return "socks-invalid-reply";
            if (input.readUnsignedByte() != 0) return "remote-connect-rejected";
            if (input.readUnsignedByte() != 0) return "socks-invalid-reply";
            int type = input.readUnsignedByte();
            int addressLength = type == 1 ? 4 : type == 4 ? 16
                    : type == 3 ? input.readUnsignedByte() : 0;
            if (addressLength == 0) return "socks-invalid-reply";
            input.readFully(new byte[addressLength + 2]);
            phase = "target-tls";
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try (SSLSocket tls = (SSLSocket) factory.createSocket(socket, target, 443, true)) {
                SSLParameters params = tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(params);
                tls.startHandshake();
                return "tcp-tls-ok";
            }
        } catch (IOException | RuntimeException failure) {
            return phase + "-failed";
        } finally {
            timer.shutdownNow();
        }
    }
}
