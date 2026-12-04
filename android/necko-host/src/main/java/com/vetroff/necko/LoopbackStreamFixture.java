package com.vetroff.necko;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** One finite local streaming response, independent of Gecko and Android. */
final class LoopbackStreamFixture implements AutoCloseable {
    static final int SIZE = 16 * 1024 * 1024;
    static final int BLOCK = 16 * 1024;
    private static final int TIMEOUT_MS = 15000;
    private final ServerSocket server;
    private final Thread worker;
    private Socket accepted;
    private boolean closed;
    private volatile boolean sent;

    LoopbackStreamFixture(String path) throws IOException {
        if (!path.matches("/necko-smoke/[a-f0-9-]+")) {
            throw new IllegalArgumentException("Invalid fixture path");
        }
        server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        server.setSoTimeout(TIMEOUT_MS);
        worker = new Thread(() -> serve(path), "necko-stream-fixture");
        worker.setDaemon(true);
        worker.start();
    }

    int port() {
        return server.getLocalPort();
    }

    static byte valueAt(int offset) {
        return (byte) (offset ^ (offset >>> 8) ^ (offset >>> 16) ^ (offset >>> 24));
    }

    private void serve(String path) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
        try (Socket socket = server.accept()) {
            synchronized (this) {
                if (closed) {
                    return;
                }
                accepted = socket;
            }
            String headers = LoopbackEchoFixture.readHeaders(socket, socket.getInputStream(), deadline);
            if (!headers.startsWith("GET " + path + " HTTP/1.1\r\n")) {
                return;
            }
            OutputStream out = socket.getOutputStream();
            out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                    + "Content-Length: " + SIZE + "\r\nCache-Control: no-store\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            byte[] block = new byte[BLOCK];
            for (int offset = 0; offset < SIZE; offset += BLOCK) {
                if (System.nanoTime() >= deadline) {
                    return;
                }
                for (int i = 0; i < block.length; i++) {
                    block[i] = valueAt(offset + i);
                }
                out.write(block);
            }
            out.flush();
            sent = true;
        } catch (IOException ignored) {
            // Fixed diagnostics at caller; never log requests.
        } finally {
            synchronized (this) {
                accepted = null;
            }
        }
    }

    boolean awaitSent() throws InterruptedException {
        worker.join(TIMEOUT_MS);
        return sent && !worker.isAlive();
    }

    @Override public void close() {
        synchronized (this) {
            closed = true;
            try {
                server.close();
            } catch (IOException ignored) {
            }
            if (accepted != null) {
                try {
                    accepted.close();
                } catch (IOException ignored) {
                }
            }
        }
        try {
            worker.join(TIMEOUT_MS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
