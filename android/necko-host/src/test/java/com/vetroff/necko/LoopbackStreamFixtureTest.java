package com.vetroff.necko;

import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

public final class LoopbackStreamFixtureTest {
    private static final String PATH = "/necko-smoke/abcdef";

    public static void main(String[] args) throws Exception {
        try (LoopbackStreamFixture fixture = new LoopbackStreamFixture(PATH);
                Socket client = new Socket("127.0.0.1", fixture.port())) {
            client.setSoTimeout(10000);
            send(client, PATH);
            InputStream input = client.getInputStream();
            String headers = LoopbackEchoFixture.readHeaders(client, input,
                    System.nanoTime() + TimeUnit.SECONDS.toNanos(10));
            if (!headers.startsWith("HTTP/1.1 200 OK\r\n")) {
                throw new AssertionError("Wrong response");
            }
            byte[] block = new byte[LoopbackStreamFixture.BLOCK];
            int total = 0;
            for (int n; (n = input.read(block)) != -1;) {
                if (n <= 0 || total + n > LoopbackStreamFixture.SIZE) {
                    throw new AssertionError("Invalid stream size");
                }
                for (int i = 0; i < n; i++) {
                    if (block[i] != LoopbackStreamFixture.valueAt(total + i)) {
                        throw new AssertionError("Stream mismatch");
                    }
                }
                total += n;
            }
            if (total != LoopbackStreamFixture.SIZE || !fixture.awaitSent()) {
                throw new AssertionError("Incomplete stream");
            }
        }
        try (LoopbackStreamFixture fixture = new LoopbackStreamFixture(PATH);
                Socket client = new Socket("127.0.0.1", fixture.port())) {
            client.setSoTimeout(3000);
            send(client, "/wrong");
            if (client.getInputStream().read() != -1 || fixture.awaitSent()) {
                throw new AssertionError("Wrong path accepted");
            }
        }
        System.out.println("Loopback stream tests passed (2 cases)");
    }

    private static void send(Socket client, String path) throws Exception {
        client.getOutputStream().write(("GET " + path + " HTTP/1.1\r\n"
                + "Host: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        client.getOutputStream().flush();
    }
}
