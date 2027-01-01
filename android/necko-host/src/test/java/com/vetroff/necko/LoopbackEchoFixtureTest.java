package com.vetroff.necko;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class LoopbackEchoFixtureTest {
    private static final String PATH = "/necko-smoke/abcdef";

    public static void main(String[] args) throws Exception {
        byte[] payload = new byte[LoopbackEchoFixture.PAYLOAD_SIZE];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) i;
        }
        try (LoopbackEchoFixture fixture = new LoopbackEchoFixture(PATH, payload);
                Socket client = new Socket("127.0.0.1", fixture.port())) {
            client.setSoTimeout(3000);
            send(client, PATH, payload);
            ByteArrayOutputStream response = new ByteArrayOutputStream();
            InputStream input = client.getInputStream();
            byte[] buffer = new byte[1024];
            for (int n; (n = input.read(buffer)) != -1;) {
                response.write(buffer, 0, n);
                if (response.size() > 8192) {
                    throw new AssertionError("Unbounded response");
                }
            }
            byte[] bytes = response.toByteArray();
            if (!fixture.awaitMatch() || bytes.length < payload.length
                    || !Arrays.equals(payload, Arrays.copyOfRange(bytes,
                            bytes.length - payload.length, bytes.length))) {
                throw new AssertionError("Echo mismatch");
            }
        }
        try (LoopbackEchoFixture fixture = new LoopbackEchoFixture(PATH, payload);
                Socket client = new Socket("127.0.0.1", fixture.port())) {
            client.setSoTimeout(3000);
            send(client, "/wrong", payload);
            try {
                if (client.getInputStream().read() != -1) {
                    throw new AssertionError("Wrong path accepted");
                }
            } catch (java.net.SocketException expected) {
                // Closing a socket with an unread request body may reset on BSD/macOS.
            }
            if (fixture.awaitMatch()) {
                throw new AssertionError("Wrong path accepted");
            }
        }
        try (LoopbackEchoFixture fixture = new LoopbackEchoFixture(PATH, payload);
                Socket client = new Socket("127.0.0.1", fixture.port())) {
            client.setSoTimeout(3000);
            client.getOutputStream().write("POST ".getBytes(StandardCharsets.US_ASCII));
            fixture.close();
            try {
                if (client.getInputStream().read() != -1) {
                    throw new AssertionError("Closed fixture returned data");
                }
            } catch (java.net.SocketException expected) {
                // A reset is also a valid close of an incomplete request.
            }
        }
        System.out.println("Loopback fixture tests passed (3 cases)");
    }

    private static void send(Socket socket, String path, byte[] payload) throws Exception {
        socket.getOutputStream().write(("POST " + path + " HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\nContent-Length: " + payload.length
                + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().write(payload);
        socket.getOutputStream().flush();
    }
}
