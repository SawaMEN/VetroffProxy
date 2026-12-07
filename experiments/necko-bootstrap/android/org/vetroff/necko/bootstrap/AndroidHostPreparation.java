package org.vetroff.necko.bootstrap;

import android.app.Application;
import android.content.Context;
import android.os.Build;

import java.io.File;
import java.io.IOException;

/**
 * Prepares app-private directories and verifies the dedicated process.
 * Does not load libraries, change process globals, or initialize XRE.
 * The caller must retain this lease until the isolated runtime exits.
 */
public final class AndroidHostPreparation implements AutoCloseable {
    public final File workspace;
    public final File profile;
    public final File cache;
    private final ProfileLease lease;

    private AndroidHostPreparation(File workspace, File profile, File cache,
                                   ProfileLease lease) {
        this.workspace = workspace;
        this.profile = profile;
        this.cache = cache;
        this.lease = lease;
    }

    private static File directory(File root, String name) throws IOException {
        File path = new File(root, name);
        if (!path.getCanonicalFile().equals(path)) {
            throw new IOException("unexpected directory alias");
        }
        if (!path.isDirectory() && !path.mkdir() && !path.isDirectory()) {
            throw new IOException("cannot create private directory");
        }
        return path;
    }

    public static AndroidHostPreparation acquire(Context context) throws IOException {
        Context app = context.getApplicationContext();
        if (app == null || Build.VERSION.SDK_INT < 28) {
            throw new IOException("dedicated process verification unavailable");
        }
        String expected = app.getPackageName() + ":vetroff_necko";
        if (!expected.equals(Application.getProcessName())) {
            throw new IOException("incorrect runtime process");
        }
        File root = app.getDir("vetroff_necko", Context.MODE_PRIVATE).getCanonicalFile();
        ProfileLease lease = ProfileLease.acquire(root);
        boolean success = false;
        try {
            File profile = directory(root, "profile");
            File cache = directory(root, "cache");
            AndroidHostPreparation preparation =
                    new AndroidHostPreparation(root, profile, cache, lease);
            success = true;
            return preparation;
        } finally {
            if (!success) lease.close();
        }
    }

    @Override public void close() throws IOException { lease.close(); }
}
