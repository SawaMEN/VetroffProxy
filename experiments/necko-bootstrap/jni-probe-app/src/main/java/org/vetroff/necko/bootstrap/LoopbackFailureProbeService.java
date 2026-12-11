package org.vetroff.necko.bootstrap;

/** Fixed parallel loopback failure regression in its own process. */
public final class LoopbackFailureProbeService extends XreProbeService {
    @Override protected boolean extractedProbe() { return true; }
    @Override protected boolean loopbackProbe() { return true; }
    @Override protected boolean loopbackFailureProbe() { return true; }
}
