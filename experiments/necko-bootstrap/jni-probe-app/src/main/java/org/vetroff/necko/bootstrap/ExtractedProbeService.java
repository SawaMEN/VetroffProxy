package org.vetroff.necko.bootstrap;

/** Separate process using the actual extracted adapter, not the shell's XPCOM owner. */
public final class ExtractedProbeService extends XreProbeService {
    @Override protected boolean extractedProbe() { return true; }
}
