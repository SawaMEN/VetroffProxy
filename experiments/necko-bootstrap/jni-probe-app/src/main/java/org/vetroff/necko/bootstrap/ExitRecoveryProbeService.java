package org.vetroff.necko.bootstrap;

/** Verifies acquisition of the disposable workspace after confirmed process exit. */
public final class ExitRecoveryProbeService extends ExitLeaseProbeService {
    @Override protected boolean recoveryProbe() { return true; }
}
