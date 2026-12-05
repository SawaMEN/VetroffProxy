package com.vetroff.necko;

import java.io.DataInputStream;
import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/** Local-only deterministic SOCKS rejection and invalid-response coverage. */
public final class NeckoTcpProbeTest {
    private static final String TOKEN = "0123456789abcdef0123456789abcdef";
    private static final String TARGET = "test.example";

    public static void main(String[] args) throws Exception {
        for (String invalid : new String[]{"", "example", "127.0.0.1",
                "a..example", "a.example/", "-a.example", "a.example:443"}) {
            if (NeckoTcpProbe.validTarget(invalid)) throw new AssertionError("Invalid host accepted");
        }
        if (!NeckoTcpProbe.validTarget(TARGET)) throw new AssertionError("Valid host rejected");
        if (!"invalid-probe-configuration".equals(NeckoTcpProbe.run(0, TOKEN, TARGET))) {
            throw new AssertionError("Invalid port accepted");
        }
        check("socks-method-rejected", 0);
        check("socks-auth-rejected", 1);
        check("remote-connect-rejected", 2);
        check("socks-invalid-reply", 3);
        check("target-tls-failed", 4);
        for (String line : new String[]{"HTTP/1.1 200 OK\r\n", "HTTP/1.0 404 Not Found\r\n",
                "HTTP/1.1 503 Service Unavailable\r\n"}) {
            if (!NeckoTcpProbe.validHttpStatus(new ByteArrayInputStream(
                    line.getBytes(StandardCharsets.US_ASCII)))) throw new AssertionError("Valid HTTP response rejected");
        }
        for (String line : new String[]{"", "HTTP/1.1 200 OK\n", "HTTP/1.1 100 Continue\r\n",
                "HTTP/1.1 999 Invalid\r\n", "HTTP/2 200 OK\r\n", "HTTP/1.1 200\rX",
                "HTTP/1.1 200 " + new String(new char[512]).replace('\0', 'x') + "\r\n"}) {
            if (NeckoTcpProbe.validHttpStatus(new ByteArrayInputStream(
                    line.getBytes(StandardCharsets.US_ASCII)))) throw new AssertionError("Invalid HTTP response accepted");
        }
        System.out.println("TCP probe tests passed (5 socket cases and 10 HTTP status cases)");
    }

    private static void check(String expected, int scenario) throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            listener.setSoTimeout(5000);
            FutureTask<Void> task = new FutureTask<>(() -> {
                try (Socket client = listener.accept()) {
                    client.setSoTimeout(5000);
                    DataInputStream in = new DataInputStream(client.getInputStream());
                    OutputStream out = client.getOutputStream();
                    expect(in, new byte[]{5, 1, 2});
                    if (scenario == 0) {
                        out.write(new byte[]{5, 0});
                        out.flush();
                    } else {
                        out.write(new byte[]{5, 2});
                        out.flush();
                        expect(in, new byte[]{1, 7});
                        expect(in, "vetroff".getBytes(StandardCharsets.US_ASCII));
                        expect(in, new byte[]{32});
                        expect(in, TOKEN.getBytes(StandardCharsets.US_ASCII));
                        out.write(new byte[]{1, (byte) (scenario == 1 ? 1 : 0)});
                        out.flush();
                        if (scenario >= 2) {
                            byte[] name = TARGET.getBytes(StandardCharsets.US_ASCII);
                            expect(in, new byte[]{5, 1, 0, 3, (byte) name.length});
                            expect(in, name);
                            expect(in, new byte[]{1, (byte) 187});
                            if (scenario == 2) {
                                out.write(new byte[]{5, 5, 0, 1, 0, 0, 0, 0, 0, 0});
                            } else if (scenario == 3) {
                                out.write(new byte[]{5, 0, 0, 99});
                            } else {
                                out.write(new byte[]{5, 0, 0, 1, 0, 0, 0, 0, 0, 0});
                            }
                            out.flush();
                        }
                    }
                    // Case 4 closes before any TLS response. A successful
                    // SOCKS handshake must not be reported as verified TLS.
                    if (scenario != 4 && in.read() != -1) {
                        throw new AssertionError("Probe continued after rejection");
                    }
                }
                return null;
            });
            Thread server = new Thread(task, "tcp-probe-fixture");
            server.setDaemon(true);
            server.start();
            String actual = NeckoTcpProbe.run(listener.getLocalPort(), TOKEN, TARGET);
            task.get(8, TimeUnit.SECONDS);
            if (!expected.equals(actual)) {
                throw new AssertionError("Expected " + expected + ", got " + actual);
            }
        }
    }

    private static void expect(DataInputStream in, byte[] expected) throws Exception {
        byte[] actual = new byte[expected.length];
        in.readFully(actual);
        if (!Arrays.equals(expected, actual)) throw new AssertionError("Unexpected SOCKS message");
    }
}
