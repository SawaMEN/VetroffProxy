package org.vetroff.necko.bootstrap;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Four fixed local fixtures, never a relay. All handlers overlap before replying. */
final class LoopbackFailureFixture implements AutoCloseable {
    private final ServerSocket server = new ServerSocket();
    private final Thread acceptor;
    private final List<Thread> handlers = new ArrayList<>();
    private final Set<Socket> peers = new HashSet<>();
    private final Set<Integer> paths = new HashSet<>();
    private final CountDownLatch arrived = new CountDownLatch(4);
    private final AtomicInteger completed = new AtomicInteger();
    private volatile boolean failed;
    private boolean closed;

    LoopbackFailureFixture() throws IOException {
        try {
            server.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127,0,0,1}), 0), 4);
            server.setSoTimeout(12000);
        } catch (IOException | RuntimeException e) {
            server.close();
            throw e;
        }
        acceptor = new Thread(this::accept, "NeckoFailureAccept");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    int port() { return server.getLocalPort(); }

    private void accept() {
        try {
            for (int i = 0; i < 4; ++i) {
                Socket socket = server.accept();
                synchronized (this) {
                    if (closed) { socket.close(); return; }
                    peers.add(socket);
                    Thread handler = new Thread(() -> handle(socket), "NeckoFailurePeer");
                    handler.setDaemon(true);
                    handlers.add(handler);
                    handler.start();
                }
            }
        } catch (IOException e) { failed = true; }
    }

    private void handle(Socket socket) {
        try (Socket client = socket) {
            if (!client.getInetAddress().isLoopbackAddress()) throw new IOException("peer");
            client.setSoTimeout(8000);
            ByteArrayOutputStream headers = new ByteArrayOutputStream();
            int ending = 0;
            while (headers.size() < 8192) {
                int next = client.getInputStream().read();
                if (next < 0) throw new IOException("headers");
                headers.write(next);
                ending = (ending << 8) | next;
                if (ending == 0x0d0a0d0a) break;
            }
            if (ending != 0x0d0a0d0a) throw new IOException("header limit");
            String request = new String(headers.toByteArray(), StandardCharsets.US_ASCII);
            int index = -1;
            for (int i = 0; i < 4; i++) {
                String prefix = "GET /vetroff-necko-failure/" + i;
                if (request.startsWith(prefix + " HTTP/1.1\r\n")
                        || request.startsWith(prefix + " HTTP/1.0\r\n")) index = i;
            }
            synchronized (this) {
                if (index < 0 || !paths.add(index)) throw new IOException("path");
            }
            arrived.countDown();
            if (!arrived.await(6, TimeUnit.SECONDS)) throw new IOException("no overlap");
            String body = index == 0 ? "loopback-ok" : "part";
            int length = index == 0 ? body.length() : 128;
            client.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    + "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                    + length + "\r\n\r\n" + body).getBytes(StandardCharsets.US_ASCII));
            client.getOutputStream().flush();
            // 1 closes early; 2 and 3 remain open until the client cancels.
            if (index >= 2 && client.getInputStream().read() != -1) {
                throw new IOException("unexpected client bytes");
            }
            completed.incrementAndGet();
        } catch (IOException | InterruptedException e) {
            failed = true;
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
        } finally {
            synchronized (this) { peers.remove(socket); }
        }
    }

    boolean awaitSuccess() throws InterruptedException {
        acceptor.join(1500);
        List<Thread> copy;
        synchronized (this) { copy = new ArrayList<>(handlers); }
        for (Thread thread : copy) thread.join(1000);
        return !failed && arrived.getCount() == 0 && completed.get() == 4
                && !acceptor.isAlive() && copy.size() == 4
                && copy.stream().noneMatch(Thread::isAlive);
    }

    String result() { return "handlers completed: " + completed.get() + "/4; failed=" + failed; }

    @Override public void close() {
        synchronized (this) {
            closed = true;
            try { server.close(); } catch (IOException ignored) {}
            for (Socket peer : peers) {
                try { peer.close(); } catch (IOException ignored) {}
            }
        }
        try {
            acceptor.join(1000);
            List<Thread> copy;
            synchronized (this) { copy = new ArrayList<>(handlers); }
            for (Thread thread : copy) thread.join(1000);
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}
