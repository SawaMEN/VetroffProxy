package org.vetroff.necko.bootstrap;

/** Host-controlled offline lifecycle, in a distinct private process. */
public final class LifecycleProbeService extends XreProbeService {
    @Override protected boolean extractedProbe() { return true; }
    @Override protected boolean lifecycleProbe() { return true; }
}
