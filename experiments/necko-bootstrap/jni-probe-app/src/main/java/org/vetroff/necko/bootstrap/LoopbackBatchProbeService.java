package org.vetroff.necko.bootstrap;

/** Separate regression process for multiple requests in one XPCOM lifecycle. */
public final class LoopbackBatchProbeService extends XreProbeService {
    @Override protected boolean extractedProbe() { return true; }
    @Override protected boolean loopbackProbe() { return true; }
    @Override protected boolean loopbackBatchProbe() { return true; }
}
