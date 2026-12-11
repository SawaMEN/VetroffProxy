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

/** Bounded HTTP exchange(s), bound exclusively to IPv4 loopback. */
final class LoopbackFixture implements AutoCloseable {
    private static final String BODY = "vetroff-necko-loopback-v1";
    private final ServerSocket server;
    private final Thread worker;
    private volatile Socket peer;
    private final int count;
    private volatile int served;
    private volatile IOException failure;

    LoopbackFixture() throws IOException { this(false); }

    LoopbackFixture(boolean batch) throws IOException {
        count = batch ? 3 : 1;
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
        for (int i = 0; i < count; i++) {
            if (!serveOne(i)) return;
        }
    }

    private boolean serveOne(int index) {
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
            String path = "/vetroff-necko-probe" + (count == 3 ? "/" + index : "");
            if (!(request.startsWith("GET " + path + " HTTP/1.1\r\n")
                    || request.startsWith("GET " + path + " HTTP/1.0\r\n"))) {
                throw new IOException("unexpected HTTP request line");
            }
            byte[] body = (BODY + (count == 3 ? "/" + index : "")).getBytes(StandardCharsets.US_ASCII);
            String status = count == 3 && index == 1 ? "404 Not Found" : "200 OK";
            OutputStream out = client.getOutputStream();
            out.write(("HTTP/1.1 " + status + "\r\nContent-Type: text/plain\r\n"
                    + "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                    + body.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(body);
            out.flush();
            served++;
            return true;
        } catch (IOException ex) {
            failure = ex;
            return false;
        } finally {
            peer = null;
        }
    }

    boolean awaitSuccess() throws InterruptedException {
        worker.join(2000);
        return served == count && !worker.isAlive() && failure == null;
    }

    String result() {
        return failure == null ? ("responses sent: " + served + "/" + count) : failure.toString();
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
