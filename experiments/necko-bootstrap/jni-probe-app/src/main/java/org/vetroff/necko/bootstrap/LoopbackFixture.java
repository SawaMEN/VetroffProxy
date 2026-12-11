package org.vetroff.necko.bootstrap;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/** One bounded HTTP exchange, bound exclusively to IPv4 loopback. */
final class LoopbackFixture implements AutoCloseable {
    private static final String BODY = "vetroff-necko-loopback-v1";
    private final ServerSocket server;
    private final Thread worker;
    private volatile Socket peer;
    private volatile boolean served;
    private volatile IOException failure;

    LoopbackFixture() throws IOException {
        server = new ServerSocket();
        try {
            server.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127,0,0,1}), 0), 1);
            server.setSoTimeout(20_000);
        } catch (IOException | RuntimeException ex) {
            server.close();
            throw ex;
        }
        worker = new Thread(this::serve, "NeckoLoopbackFixture");
        worker.setDaemon(true);
        worker.start();
    }

    int port() { return server.getLocalPort(); }

    private void serve() {
        try (Socket client = server.accept()) {
            peer = client;
            if (!client.getInetAddress().isLoopbackAddress()) {
                throw new IOException("non-loopback client");
            }
            client.setSoTimeout(5000);
            InputStream in = client.getInputStream();
            ByteArrayOutputStream headers = new ByteArrayOutputStream();
            int ending = 0;
            while (headers.size() < 8192) {
                int next = in.read();
                if (next < 0) throw new IOException("incomplete HTTP headers");
                headers.write(next);
                ending = (ending << 8) | next;
                if (ending == 0x0d0a0d0a) break;
            }
            if (ending != 0x0d0a0d0a) throw new IOException("oversized HTTP headers");
            String request = new String(headers.toByteArray(), StandardCharsets.US_ASCII);
            if (!(request.startsWith("GET /vetroff-necko-probe HTTP/1.1\r\n")
                    || request.startsWith("GET /vetroff-necko-probe HTTP/1.0\r\n"))) {
                throw new IOException("unexpected HTTP request line");
            }
            byte[] body = BODY.getBytes(StandardCharsets.US_ASCII);
            OutputStream out = client.getOutputStream();
            out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    + "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                    + body.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(body);
            out.flush();
            served = true;
        } catch (IOException ex) {
            failure = ex;
        } finally {
            peer = null;
        }
    }

    boolean awaitSuccess() throws InterruptedException {
        worker.join(2000);
        return served && !worker.isAlive() && failure == null;
    }

    String result() {
        return failure == null ? (served ? "response sent" : "no response sent") : failure.toString();
    }

    @Override public void close() {
        try { server.close(); } catch (IOException ignored) {}
        Socket client = peer;
        if (client != null) {
            try { client.close(); } catch (IOException ignored) {}
        }
        try { worker.join(6000); }
        catch (InterruptedException ex) { Thread.currentThread().interrupt(); }
    }
}
