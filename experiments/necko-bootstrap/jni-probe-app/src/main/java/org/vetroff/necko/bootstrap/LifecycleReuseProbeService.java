package org.vetroff.necko.bootstrap;

/** A second private process reuses the cleanly released offline workspace. */
public final class LifecycleReuseProbeService extends XreProbeService {
    @Override protected boolean extractedProbe() { return true; }
    @Override protected boolean lifecycleProbe() { return true; }
    @Override protected boolean lifecycleReuseProbe() { return true; }
}
