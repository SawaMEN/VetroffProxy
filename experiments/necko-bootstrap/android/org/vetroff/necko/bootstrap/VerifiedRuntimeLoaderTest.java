package org.vetroff.necko.bootstrap;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class VerifiedRuntimeLoaderTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }
    private static String hash(byte[] bytes) throws Exception {
        StringBuilder text = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-256").digest(bytes)) {
            text.append(String.format(java.util.Locale.ROOT, "%02x", value & 0xff));
        }
        return text.toString();
    }
    public static void main(String[] args) throws Exception {
        File root = Files.createTempDirectory("vetroff-loader-").toFile();
        File a = new File(root, "liba.so");
        File b = new File(root, "libb.so");
        File archive = new File(root, "omni.ja");
        try {
            byte[] elf = new byte[128];
            elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
            elf[4] = 2; elf[5] = 1; elf[6] = 1;
            elf[16] = 3; elf[18] = (byte) 0xb7; elf[20] = 1;
            Files.write(a.toPath(), elf);
            byte[] resource = {1, 2, 3};
            Files.write(archive.toPath(), resource);
            String digest = hash(elf), omni = hash(resource);
            List<VerifiedRuntimeLoader.Library> manifest = Arrays.asList(
                    new VerifiedRuntimeLoader.Library(a.getName(), digest),
                    new VerifiedRuntimeLoader.Library(b.getName(), digest));
            VerifiedRuntimeLoader loader = new VerifiedRuntimeLoader();
            List<String> loaded = new ArrayList<>();
            try {
                loader.loadChecked(root, manifest, archive.getName(), omni, loaded::add);
                throw new AssertionError("missing artifact accepted");
            } catch (IOException expected) {
                check(loaded.isEmpty());
            }
            Files.write(b.toPath(), elf);
            loader.loadChecked(root, manifest, archive.getName(), omni, loaded::add);
            check(loaded.equals(Arrays.asList(a.getCanonicalPath(), b.getCanonicalPath())));
            try {
                loader.loadChecked(root, manifest, archive.getName(), omni, loaded::add);
                throw new AssertionError("second load accepted");
            } catch (IllegalStateException expected) {
                check(loaded.size() == 2);
            }
            VerifiedRuntimeLoader partial = new VerifiedRuntimeLoader();
            try {
                partial.loadChecked(root, manifest, archive.getName(), omni,
                        path -> { throw new UnsatisfiedLinkError("fixture"); });
                throw new AssertionError("load error swallowed");
            } catch (UnsatisfiedLinkError expected) {
                // A failed native load cannot be retried in this session.
            }
            try {
                partial.loadChecked(root, manifest, archive.getName(), omni, loaded::add);
                throw new AssertionError("failed load retried");
            } catch (IllegalStateException expected) {
                check(loaded.size() == 2);
            }
            VerifiedRuntimeLoader duplicate = new VerifiedRuntimeLoader();
            try {
                duplicate.loadChecked(root, Arrays.asList(manifest.get(0), manifest.get(0)),
                        archive.getName(), omni, loaded::add);
                throw new AssertionError("duplicate library accepted");
            } catch (IOException expected) {
                check(loaded.size() == 2);
            }
        } finally {
            Files.deleteIfExists(a.toPath());
            Files.deleteIfExists(b.toPath());
            Files.deleteIfExists(archive.toPath());
            Files.deleteIfExists(root.toPath());
        }
    }
}
