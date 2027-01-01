package com.vetroff.necko;

import android.os.Looper;
import android.os.SystemClock;
import java.io.IOException;
import java.io.InputStream;
import java.util.Timer;
import java.util.TimerTask;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.mozilla.geckoview.GeckoResult;
import org.mozilla.geckoview.GeckoRuntime;
import org.mozilla.geckoview.GeckoWebExecutor;
import org.mozilla.geckoview.WebRequest;
import org.mozilla.geckoview.WebResponse;

/** Finite loopback download, not a CONNECT tunnel or VPN throughput test. */
public final class NeckoStreamSmoke {
    private final GeckoWebExecutor executor;
    private final AtomicBoolean used = new AtomicBoolean();

    NeckoStreamSmoke(GeckoRuntime runtime) {
        executor = new GeckoWebExecutor(runtime);
    }

    /** Non-Looper worker only. Returns a fixed status and local elapsed time. */
    public String run() {
        if (Looper.myLooper() != null || !used.compareAndSet(false, true)) {
            throw new IllegalStateException("One non-Looper worker required");
        }
        String path = "/necko-smoke/" + UUID.randomUUID().toString();
        GeckoResult<WebResponse> pending = null;
        Timer watchdog = new Timer("necko-stream-watchdog", true);
        AtomicReference<InputStream> activeBody = new AtomicReference<>();
        AtomicBoolean timedOut = new AtomicBoolean();
        long start = SystemClock.elapsedRealtime();
        try (LoopbackStreamFixture fixture = new LoopbackStreamFixture(path)) {
            pending = executor.fetch(new WebRequest.Builder(
                    "http://127.0.0.1:" + fixture.port() + path)
                    .cacheMode(WebRequest.CACHE_MODE_NO_STORE).build(),
                    GeckoWebExecutor.FETCH_FLAGS_ANONYMOUS
                            | GeckoWebExecutor.FETCH_FLAGS_NO_REDIRECTS);
            GeckoResult<WebResponse> activePending = pending;
            watchdog.schedule(new TimerTask() {
                @Override public void run() {
                    timedOut.set(true);
                    InputStream stream = activeBody.get();
                    if (stream != null) {
                        try {
                            stream.close();
                        } catch (IOException | RuntimeException ignored) {
                        }
                    }
                    fixture.close();
                    try {
                        activePending.cancel();
                    } catch (RuntimeException | LinkageError ignored) {
                    }
                }
            }, 30000);
            WebResponse response = pending.poll(15000);
            if (response == null) {
                return "no-response";
            }
            try (InputStream body = response.body) {
                activeBody.set(body);
                if (body == null || response.statusCode != 200 || response.redirected) {
                    return "unexpected-response";
                }
                byte[] buffer = new byte[LoopbackStreamFixture.BLOCK];
                int offset = 0;
                while (offset < LoopbackStreamFixture.SIZE) {
                    if (timedOut.get() || SystemClock.elapsedRealtime() - start > 30000) {
                        return "stream-deadline";
                    }
                    int n = body.read(buffer, 0,
                            Math.min(buffer.length, LoopbackStreamFixture.SIZE - offset));
                    if (n <= 0) {
                        return timedOut.get() ? "stream-deadline" : "short-response";
                    }
                    for (int i = 0; i < n; i++) {
                        if (buffer[i] != LoopbackStreamFixture.valueAt(offset + i)) {
                            return "stream-mismatch";
                        }
                    }
                    offset += n;
                }
                // GeckoInputStream's scalar read is not a reliable single-byte
                // primitive at the pinned revision. Use the bulk overload.
                if (body.read(buffer, 0, 1) != -1) {
                    return timedOut.get() ? "stream-deadline" : "extra-response";
                }
            } finally {
                activeBody.set(null);
            }
            if (!fixture.awaitSent()) {
                return "fixture-failed";
            }
            return "stream-ok / 16 MiB / " + (SystemClock.elapsedRealtime() - start) + " ms";
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return "interrupted";
        } catch (VirtualMachineError | ThreadDeath fatal) {
            throw fatal;
        } catch (Throwable failure) {
            return timedOut.get() ? "stream-deadline" : "native-stream-failed";
        } finally {
            watchdog.cancel();
            if (pending != null) {
                try {
                    pending.cancel();
                } catch (RuntimeException | LinkageError ignored) {
                }
            }
        }
    }
}
