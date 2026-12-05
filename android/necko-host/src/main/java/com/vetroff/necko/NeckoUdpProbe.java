package com.vetroff.necko;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** One authenticated UDP v1 echo to an explicitly supplied test endpoint. */
public final class NeckoUdpProbe {
    private NeckoUdpProbe() {}

    static byte[] ipv4(String address) {
        if (address == null) return null;
        String[] parts = address.split("\\.", -1);
        if (parts.length != 4) return null;
        byte[] result = new byte[4];
        for (int i = 0; i < 4; i++) {
            if (!parts[i].matches("0|[1-9][0-9]{0,2}")) return null;
            int n = Integer.parseInt(parts[i]);
            if (n > 255) return null;
            result[i] = (byte) n;
        }
        // Unicast echo fixtures only.
        int first = result[0] & 255;
        if (first == 0 || first >= 224) return null;
        return result;
    }

    public static boolean validTarget(String address, int port) {
        return ipv4(address) != null && port > 0 && port <= 65535;
    }

    /** Fixed status only. No direct UDP socket or fallback is opened. */
    public static String run(int listenerPort, String token, String target, int targetPort) {
        byte[] address = ipv4(target);
        if (listenerPort < 1 || listenerPort > 65535 || token == null
                || !token.matches("[0-9a-f]{32}") || address == null
                || targetPort < 1 || targetPort > 65535) {
            return "invalid-udp-configuration";
        }
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        byte[] wire = new byte[10 + nonce.length];
        wire[3] = 1;
        System.arraycopy(address, 0, wire, 4, 4);
        wire[8] = (byte) (targetPort >>> 8);
        wire[9] = (byte) targetPort;
        System.arraycopy(nonce, 0, wire, 10, nonce.length);
        ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
        String phase = "udp-loopback";
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            timer.schedule(() -> {
                try { socket.close(); } catch (IOException ignored) {}
            }, 25, TimeUnit.SECONDS);
            socket.connect(new InetSocketAddress("127.0.0.1", listenerPort), 3000);
            socket.setSoTimeout(18000);
            DataInputStream input = new DataInputStream(socket.getInputStream());
            OutputStream output = socket.getOutputStream();
            phase = "udp-auth";
            output.write(new byte[]{5, 1, 2});
            output.flush();
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 2) {
                return "udp-method-rejected";
            }
            output.write(new byte[]{1, 7});
            output.write("vetroff".getBytes(StandardCharsets.US_ASCII));
            output.write(32);
            output.write(token.getBytes(StandardCharsets.US_ASCII));
            output.flush();
            if (input.readUnsignedByte() != 1 || input.readUnsignedByte() != 0) {
                return "udp-auth-rejected";
            }
            phase = "udp-exchange";
            output.write(new byte[]{5, (byte) 0xf0, 0, 0, 0, (byte) wire.length});
            output.write(wire);
            output.flush();
            int version = input.readUnsignedByte();
            int status = input.readUnsignedByte();
            int size = input.readUnsignedShort();
            if (version != 5 || size > 1232 || (status != 0 && size != 0)) {
                return "udp-invalid-reply";
            }
            if (status != 0) return "udp-remote-rejected-" + status;
            if (size == 0) return "udp-no-response";
            if (size != wire.length) return "udp-invalid-reply";
            byte[] received = new byte[size];
            input.readFully(received);
            return Arrays.equals(wire, received) ? "udp-echo-ok" : "udp-echo-mismatch";
        } catch (IOException | RuntimeException failure) {
            return phase + "-failed";
        } finally {
            timer.shutdownNow();
        }
    }
}
