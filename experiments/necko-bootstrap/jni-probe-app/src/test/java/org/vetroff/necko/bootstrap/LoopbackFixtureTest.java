package org.vetroff.necko.bootstrap;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

public final class LoopbackFixtureTest {
    private static String request(int port, String path) throws Exception {
        try (Socket socket = new Socket(InetAddress.getByAddress(new byte[]{127,0,0,1}), port)) {
            socket.setSoTimeout(3000);
            socket.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[512];
            for (int n; (n = in.read(buf)) != -1;) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.US_ASCII);
        }
    }

    private static void require(boolean value) {
        if (!value) throw new AssertionError("loopback fixture mismatch");
    }

    public static void main(String[] args) throws Exception {
        try (LoopbackFixture fixture = new LoopbackFixture()) {
            String result = request(fixture.port(), "/vetroff-necko-probe");
            require(result.startsWith("HTTP/1.1 200") && result.endsWith("vetroff-necko-loopback-v1"));
            require(fixture.awaitSuccess());
        }
        try (LoopbackFixture fixture = new LoopbackFixture(true)) {
            for (int i = 0; i < 3; i++) {
                String result = request(fixture.port(), "/vetroff-necko-probe/" + i);
                require(result.startsWith(i == 1 ? "HTTP/1.1 404" : "HTTP/1.1 200"));
                require(result.endsWith("vetroff-necko-loopback-v1/" + i));
            }
            require(fixture.awaitSuccess());
        }
        try (LoopbackFixture fixture = new LoopbackFixture(true)) {
            request(fixture.port(), "/unexpected");
            require(!fixture.awaitSuccess());
        }
    }
}
