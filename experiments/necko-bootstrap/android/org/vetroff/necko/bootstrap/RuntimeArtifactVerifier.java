package org.vetroff.necko.bootstrap;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Verify app-private, immutable extracted artifacts against digests
 * supplied by a trusted build manifest, not by an untrusted download.
 * This is a preflight check, not a signature verifier or a loader.
 */
public final class RuntimeArtifactVerifier {
    private RuntimeArtifactVerifier() {}

    public static File verify(File directory, String name, String sha256,
                              boolean arm64Library) throws IOException {
        if (name == null || name.isEmpty() || name.equals(".") || name.equals("..")
                || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0
                || name.indexOf(0) >= 0) {
            throw new IOException("invalid artifact name");
        }
        if (sha256 == null || !sha256.matches("[0-9a-f]{64}")) {
            throw new IOException("invalid trusted digest");
        }
        File root = directory.getCanonicalFile();
        File file = new File(root, name);
        if (!root.isDirectory() || !file.equals(file.getCanonicalFile())
                || !file.isFile()) throw new IOException("invalid artifact path");

        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
        byte[] header = new byte[64];
        int headerSize = 0;
        long bytes = 0;
        byte[] buffer = new byte[65536];
        try (FileInputStream stream = new FileInputStream(file)) {
            int read;
            while ((read = stream.read(buffer)) != -1) {
                int copy = Math.min(read, header.length - headerSize);
                System.arraycopy(buffer, 0, header, headerSize, copy);
                headerSize += copy;
                bytes += read;
                digest.update(buffer, 0, read);
            }
        }
        if (bytes == 0) throw new IOException("empty artifact");
        byte[] expected = new byte[32];
        for (int i = 0; i < expected.length; ++i) {
            expected[i] = (byte) Integer.parseInt(sha256.substring(i * 2, i * 2 + 2), 16);
        }
        if (!MessageDigest.isEqual(expected, digest.digest())) {
            throw new IOException("artifact digest mismatch");
        }
        if (arm64Library && (bytes <= 64 || headerSize != 64
                || header[0] != 0x7f || header[1] != 'E'
                || header[2] != 'L' || header[3] != 'F'
                || header[4] != 2 || header[5] != 1 || header[6] != 1
                || header[16] != 3 || header[17] != 0
                || (header[18] & 0xff) != 0xb7 || header[19] != 0
                || header[20] != 1 || header[21] != 0
                || header[22] != 0 || header[23] != 0)) {
            throw new IOException("not an AArch64 ELF shared object");
        }
        return file;
    }
}
