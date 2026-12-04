package com.vetroff.necko;

import android.os.Looper;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.mozilla.geckoview.GeckoResult;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoWebExecutor;
import org.mozilla.geckoview.WebRequest;
import org.mozilla.geckoview.WebResponse;

/**
 * Device diagnostic for GeckoView's real native HTTP/JNI path.
 * One bounded binary POST and echo on IPv4 loopback, not a tunnel.
 * No Vetroff profile or active VPN is permitted.
 */
public final class NeckoLoopbackSmoke {
    private static final int TIMEOUT_MS = 10000;
    private final GeckoWebExecutor executor;
    private final AtomicBoolean used = new AtomicBoolean();

    NeckoLoopbackSmoke(GeckoRuntime runtime) {
        executor = new GeckoWebExecutor(runtime);
    }

    /** Run once on a non-Looper worker; returns a fixed diagnostic label. */
    public String run() {
        if (Looper.myLooper() != null) {
            throw new IllegalStateException("Loopback smoke requires a non-Looper worker");
        }
        if (!used.compareAndSet(false, true)) {
            throw new IllegalStateException("Loopback smoke already used");
        }
        String path = "/necko-smoke/" + UUID.randomUUID().toString();
        byte[] payload = new byte[LoopbackEchoFixture.PAYLOAD_SIZE];
        new SecureRandom().nextBytes(payload);
        ByteBuffer upload = ByteBuffer.allocateDirect(payload.length);
        upload.put(payload);
        upload.flip();
        GeckoResult<WebResponse> pending = null;
        try (LoopbackEchoFixture fixture = new LoopbackEchoFixture(path, payload)) {
            WebRequest request = new WebRequest.Builder(
                    "http://127.0.0.1:" + fixture.port() + path)
                    .method("POST")
                    .cacheMode(WebRequest.CACHE_MODE_NO_STORE)
                    .header("Content-Type", "application/octet-stream")
                    .body(upload)
                    .build();
            pending = executor.fetch(request, GeckoWebExecutor.FETCH_FLAGS_ANONYMOUS
                    | GeckoWebExecutor.FETCH_FLAGS_NO_REDIRECTS);
            WebResponse response = pending.poll(TIMEOUT_MS);
            if (response == null) {
                return "no-response";
            }
            try (InputStream body = response.body) {
                if (response.statusCode != 200 || response.redirected || body == null) {
                    return "unexpected-response";
                }
                byte[] echo = new byte[payload.length];
                int offset = 0;
                while (offset < echo.length) {
                    int n = body.read(echo, offset, echo.length - offset);
                    if (n <= 0) {
                        return "short-response";
                    }
                    offset += n;
                }
                if (!Arrays.equals(payload, echo) || body.read(new byte[1], 0, 1) != -1) {
                    return "echo-mismatch";
                }
            }
            return fixture.awaitMatch() ? "loopback-ok" : "fixture-failed";
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return "interrupted";
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            return "native-request-failed";
        } finally {
            // A GeckoResult may not support cancellation; this is best-effort.
            // Closing the fixture independently releases its local sockets.
            if (pending != null) {
                try {
                    pending.cancel();
                } catch (RuntimeException | LinkageError ignored) {
                }
            }
        }
    }
}
