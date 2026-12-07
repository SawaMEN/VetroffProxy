package org.vetroff.necko.bootstrap;

import android.os.Bundle;
import org.mozilla.gecko.GeckoThread;

/** Device-control experiment only; register in the dedicated private process. */
public final class OfficialGeckoService extends NeckoProcessService {
    @Override protected ProcessSession.Backend createBackend() {
        return new OfficialGeckoBackend(this);
    }

    @Override protected void appendDiagnostics(Bundle data) {
        data.putInt("process_pid", android.os.Process.myPid());
        data.putBoolean("profile_ready",
                GeckoThread.isStateAtLeast(GeckoThread.State.PROFILE_READY));
        data.putBoolean("gecko_running", GeckoThread.isState(GeckoThread.State.RUNNING));
    }
}
