package org.vetroff.necko.bootstrap;

public final class NativeProcessBackendTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }
    public static void main(String[] args) throws Exception {
        check(args.length == 2);
        System.load(args[0]);
        NativeProcessBackend backend = new NativeProcessBackend();
        ProcessSession session = new ProcessSession(backend);
        if ("early".equals(args[1])) {
            check(backend.requestStop());
            check(session.start());
        } else if ("session".equals(args[1])) {
            check(session.start());
            check(!session.start());
            check(!session.awaitTermination(0));
            check(session.requestStop());
        } else {
            throw new IllegalArgumentException("scenario");
        }
        check(session.awaitTermination(5000));
        check(session.failure() == null && session.exitCode() == 17);
        check(backend.requestStop());
        check(backend.run() == -1001);
        check(!session.start());
    }
}
