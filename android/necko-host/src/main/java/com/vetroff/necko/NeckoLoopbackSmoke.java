package com.vetroff.necko;

import android.os.Looper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoWebExecutor;
import org.mozilla.geckoview.WebRequest;
import org.mozilla.geckoview.WebResponse;

/**
 * Device diagnostic for GeckoView's real native HTTP/JNI path.
 * Only a one-shot IPv4 loopback request is supported. It is not a tunnel,
 * does not use a Vetroff profile, and must not run inside an active VPN.
 */
public final class NeckoLoopbackSmoke {
    private static final int TIMEOUT_MS = 5000;
    private static final int MAX_HEADERS = 8192;
    private final GeckoWebExecutor executor;
    private final AtomicBoolean used = new AtomicBoolean();

    NeckoLoopbackSmoke(GeckoRuntime runtime) {
        executor = new GeckoWebExecutor(runtime);
    }

    /**
     * Run on a worker without a Looper; the Android main thread stays free.
     * Returns only a fixed diagnostic label. The fixture accepts one request.
     */
    public String run() {
        if (Looper.myLooper() != null) {
            throw new IllegalStateException("Loopback smoke requires a non-Looper worker");
        }
        if (!used.compareAndSet(false, true)) {
            throw new IllegalStateException("Loopback smoke already used");
        }
        String path = "/necko-smoke/" + UUID.randomUUID().toString();
        AtomicBoolean matched = new AtomicBoolean();
        Thread peer = null;
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(TIMEOUT_MS);
            peer = new Thread(() -> serve(server, path, matched), "necko-loopback-fixture");
            peer.start();
            WebRequest request = new WebRequest.Builder(
                    "http://127.0.0.1:" + server.getLocalPort() + path).build();
            WebResponse response = executor.fetch(request,
                    GeckoWebExecutor.FETCH_FLAGS_ANONYMOUS
                            | GeckoWebExecutor.FETCH_FLAGS_NO_REDIRECTS).poll(2L * TIMEOUT_MS);
            if (response == null) {
                return "no-response";
            }
            try (InputStream ignored = response.body) {
                if (response.statusCode != 204 || response.redirected) {
                    return "unexpected-response";
                }
            }
            peer.join(TIMEOUT_MS);
            return matched.get() && !peer.isAlive() ? "loopback-ok" : "fixture-failed";
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return "interrupted";
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            // GeckoResult.poll declares Throwable. Do not expose URL or
            // platform exception details in the diagnostic output.
            return "native-request-failed";
        } finally {
            if (peer != null) {
                try {
                    peer.join(2L * TIMEOUT_MS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private static void serve(ServerSocket server, String path, AtomicBoolean matched) {
        try (Socket socket = server.accept()) {
            socket.setSoTimeout(TIMEOUT_MS);
            String headers = readHeaders(socket.getInputStream());
            if (!headers.startsWith("GET " + path + " HTTP/1.1\r\n")) {
                return;
            }
            byte[] response = ("HTTP/1.1 204 No Content\r\n"
                    + "Cache-Control: no-store\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            socket.getOutputStream().write(response);
            socket.getOutputStream().flush();
            matched.set(true);
        } catch (IOException ignored) {
            // The caller observes a fixed failure result.
        }
    }

    private static String readHeaders(InputStream input) throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream(256);
        int tail = 0;
        for (int i = 0; i < MAX_HEADERS; i++) {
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
}
