package org.vetroff.necko.bootstrap;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.MessageDigest;

public final class RuntimeArtifactVerifierTest {
    private static String hash(byte[] bytes) throws Exception {
        StringBuilder text = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-256").digest(bytes)) {
            text.append(String.format(java.util.Locale.ROOT, "%02x", value & 0xff));
        }
        return text.toString();
    }

    private static void rejected(File root, String name, String digest,
                                 boolean library) throws Exception {
        try {
            RuntimeArtifactVerifier.verify(root, name, digest, library);
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("unexpected accepted artifact");
    }

    public static void main(String[] args) throws Exception {
        File root = Files.createTempDirectory("vetroff-artifacts-").toFile();
        File lib = new File(root, "libxul.so");
        File archive = new File(root, "omni.ja");
        File alias = new File(root, "alias.so");
        try {
            byte[] elf = new byte[128];
            elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
            elf[4] = 2; elf[5] = 1; elf[6] = 1;
            elf[16] = 3; elf[18] = (byte) 0xb7; elf[20] = 1;
            Files.write(lib.toPath(), elf);
            String digest = hash(elf);
            if (!RuntimeArtifactVerifier.verify(root, lib.getName(), digest, true)
                    .equals(lib.getCanonicalFile())) throw new AssertionError();
            Files.createSymbolicLink(alias.toPath(), lib.toPath());
            rejected(root, alias.getName(), digest, true);
            rejected(root, "../libxul.so", digest, true);
            rejected(root, "missing.so", digest, true);
            rejected(root, lib.getName(), "invalid", true);
            elf[18] = 62;
            Files.write(lib.toPath(), elf);
            rejected(root, lib.getName(), digest, true);
            rejected(root, lib.getName(), hash(elf), true);
            byte[] resource = {1, 2, 3};
            Files.write(archive.toPath(), resource);
            RuntimeArtifactVerifier.verify(root, archive.getName(), hash(resource), false);
            Files.write(archive.toPath(), new byte[0]);
            rejected(root, archive.getName(), hash(new byte[0]), false);
        } finally {
            Files.deleteIfExists(alias.toPath());
            Files.deleteIfExists(archive.toPath());
            Files.deleteIfExists(lib.toPath());
            Files.deleteIfExists(root.toPath());
        }
    }
}
