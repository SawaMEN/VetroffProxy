package org.vetroff.necko.bootstrap;

/**
 * Private JNI transport for the process controller. The owning host must
 * load and register its backend before creating a session. Loading a
 * library alone does not establish a Gecko runtime.
 */
public final class NativeProcessBackend implements ProcessSession.Backend {
    private static native int nativeRun();
    private static native boolean nativeStop();

    @Override public int run() { return nativeRun(); }
    @Override public boolean requestStop() { return nativeStop(); }
}
