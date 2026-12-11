package org.vetroff.necko.bootstrap;

/** Dedicated extracted-engine process with a loopback-only HTTP fixture. */
public final class LoopbackProbeService extends XreProbeService {
    @Override protected boolean extractedProbe() { return true; }
    @Override protected boolean loopbackProbe() { return true; }
}
