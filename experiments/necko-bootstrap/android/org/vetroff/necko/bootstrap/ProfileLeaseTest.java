package org.vetroff.necko.bootstrap;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.concurrent.TimeUnit;

public final class ProfileLeaseTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }
    private static void busy(File root) throws IOException {
        try {
            ProfileLease duplicate = ProfileLease.acquire(root);
            duplicate.close();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("duplicate lease accepted");
    }
    private static void child(File root, String mode) throws Exception {
        Process process = new ProcessBuilder(
                new File(System.getProperty("java.home"), "bin/java").getPath(),
                "-cp", System.getProperty("java.class.path"),
                ProfileLeaseTest.class.getName(), root.getPath(), mode)
                .inheritIO().start();
        if (!process.waitFor(5, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("child timeout");
        }
        check(process.exitValue() == 0);
    }
    public static void main(String[] args) throws Exception {
        if (args.length == 2) {
            File root = new File(args[0]);
            if ("busy".equals(args[1])) busy(root);
            else if ("free".equals(args[1])) ProfileLease.acquire(root).close();
            else throw new IllegalArgumentException("mode");
            return;
        }
        File root = Files.createTempDirectory("vetroff-lease-").toFile();
        File lockFile = new File(root, ".vetroff-profile.lock");
        try {
            ProfileLease lease = ProfileLease.acquire(root);
            try {
                busy(root);
                child(root, "busy");
                busy(new File(root, "."));
                child(root, "busy");
            } finally {
                lease.close();
                lease.close();
            }
            child(root, "free");
            ProfileLease.acquire(root).close();
            // The persistent lock inode is deliberately retained.
            check(lockFile.isFile());
        } finally {
            Files.deleteIfExists(lockFile.toPath());
            Files.deleteIfExists(root.toPath());
        }
    }
}
