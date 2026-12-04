package com.vetroff.necko;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/** Package-private, one-request fixture. No Android or Gecko dependencies. */
final class LoopbackEchoFixture implements AutoCloseable {
    static final int PAYLOAD_SIZE = 4096;
    private static final int MAX_HEADERS = 8192;
    private static final int TIMEOUT_MS = 5000;
    private final ServerSocket server;
    private final Thread worker;
    private Socket accepted;
    private boolean closed;
    private volatile boolean matched;

    LoopbackEchoFixture(String path, byte[] payload) throws IOException {
        if (payload.length != PAYLOAD_SIZE || !path.matches("/necko-smoke/[a-f0-9-]+")) {
            throw new IllegalArgumentException("Invalid fixture input");
        }
        byte[] expected = payload.clone();
        server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        server.setSoTimeout(TIMEOUT_MS);
        worker = new Thread(() -> serve(path, expected), "necko-echo-fixture");
        worker.setDaemon(true);
        worker.start();
    }

    int port() {
        return server.getLocalPort();
    }

    boolean awaitMatch() throws InterruptedException {
        worker.join(TIMEOUT_MS);
        return !worker.isAlive() && matched;
    }

    private void serve(String path, byte[] expected) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
        try (Socket socket = server.accept()) {
            synchronized (this) {
                if (closed) {
                    return;
                }
                accepted = socket;
            }
            InputStream input = socket.getInputStream();
            String[] lines = readHeaders(socket, input, deadline).split("\r\n");
            if (lines.length < 2 || !lines[0].equals("POST " + path + " HTTP/1.1")) {
                return;
            }
            int length = -1;
            for (int i = 1; i < lines.length; i++) {
                String line = lines[i];
                int colon = line.indexOf(':');
                if (colon < 1) {
                    return;
                }
                String name = line.substring(0, colon).toLowerCase(Locale.ROOT);
                if (name.equals("transfer-encoding")) {
                    return;
                }
                if (name.equals("content-length")) {
                    if (length != -1) {
                        return;
                    }
                    String value = line.substring(colon + 1).trim();
                    if (!value.equals(Integer.toString(PAYLOAD_SIZE))) {
                        return;
                    }
                    length = PAYLOAD_SIZE;
                }
            }
            if (length != PAYLOAD_SIZE) {
                return;
            }
            byte[] received = new byte[PAYLOAD_SIZE];
            int offset = 0;
            while (offset < received.length) {
                setRemainingTimeout(socket, deadline);
                int n = input.read(received, offset, received.length - offset);
                if (n <= 0) {
                    return;
                }
                offset += n;
            }
            if (!Arrays.equals(expected, received)) {
                return;
            }
            byte[] header = ("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                    + "Content-Length: " + PAYLOAD_SIZE + "\r\nCache-Control: no-store\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            socket.getOutputStream().write(header);
            socket.getOutputStream().write(received);
            socket.getOutputStream().flush();
            matched = true;
        } catch (IOException ignored) {
            // Fixed failure result at the caller; no request contents logged.
        } finally {
            synchronized (this) {
                accepted = null;
            }
        }
    }

    private static void setRemainingTimeout(Socket socket, long deadline) throws IOException {
        long left = deadline - System.nanoTime();
        if (left <= 0) {
            throw new SocketTimeoutException("Fixture deadline expired");
        }
        socket.setSoTimeout((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(left)));
    }

    private static String readHeaders(Socket socket, InputStream input, long deadline)
            throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream(256);
        int tail = 0;
        for (int i = 0; i < MAX_HEADERS; i++) {
            setRemainingTimeout(socket, deadline);
            int value = input.read();
            if (value < 0) {
                throw new IOException("Incomplete fixture request");
            }
            data.write(value);
            tail = (tail << 8) | value;
            if (tail == 0x0d0a0d0a) {
                return new String(data.toByteArray(), StandardCharsets.US_ASCII);
            }
        }
        throw new IOException("Fixture header limit exceeded");
    }

    @Override
    public void close() {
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
