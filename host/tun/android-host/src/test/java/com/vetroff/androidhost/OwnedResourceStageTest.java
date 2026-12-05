package com.vetroff.androidhost;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class OwnedResourceStageTest {
    private static void expect(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    private static void expectFailure(SessionController.Stage stage) throws Exception {
        try {
            stage.start();
        } catch (IllegalStateException expected) {
            return;
        }
        throw new AssertionError("Unexpected successful acquisition");
    }

    public static void main(String[] args) throws Exception {
        List<String> events = new ArrayList<>();
        OwnedResourceStage<String> descriptor = new OwnedResourceStage<>(
                () -> { events.add("descriptor"); return "fd"; },
                value -> events.add("close-" + value), false);
        OwnedResourceStage<String> session = new OwnedResourceStage<>(
                () -> { events.add("session-" + descriptor.get()); return "session"; },
                value -> events.add("close-" + value), true);
        descriptor.start();
        session.start();
        session.stop();
        descriptor.stop();
        session.stop();
        descriptor.stop();
        expect(events.equals(Arrays.asList("descriptor", "session-fd",
                "close-session", "close-fd")), "resource ownership order");

        OwnedResourceStage<String> missing = new OwnedResourceStage<>(
                () -> null, value -> { throw new AssertionError("No value"); }, false);
        expectFailure(missing);
        missing.stop();

        OwnedResourceStage<String> ambiguous = new OwnedResourceStage<>(
                () -> { throw new IllegalStateException("private native detail"); },
                value -> { throw new AssertionError("No value"); }, true);
        expectFailure(ambiguous);
        try {
            ambiguous.stop();
            throw new AssertionError("Ambiguous native cleanup accepted");
        } catch (IllegalStateException expected) {
            expect("Resource cleanup unconfirmed".equals(expected.getMessage()),
                    "unexpected cleanup detail");
        }

        events.clear();
        OwnedResourceStage<String> brokenClose = new OwnedResourceStage<>(
                () -> "owned", value -> {
                    events.add(value);
                    throw new IllegalStateException("close error");
                }, true);
        brokenClose.start();
        try {
            brokenClose.stop();
            throw new AssertionError("Close error ignored");
        } catch (IllegalStateException expected) {
            expect("close error".equals(expected.getMessage()), "unexpected error");
        }
        brokenClose.stop();
        expect(events.equals(Arrays.asList("owned")), "ambiguous close retried");

        System.out.println("Owned resource stage tests passed (4 cases)");
    }
}
