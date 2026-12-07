package org.vetroff.necko.bootstrap;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;

/**
 * Exclusive lease for a dedicated Vetroff-owned workspace. All participating
 * hosts must use this lock and must never unlink the lock file.
 * Not interchangeable with Mozilla's own profile lock.
 */
public final class ProfileLease implements AutoCloseable {
    private static final java.util.Set<File> ACTIVE = new java.util.HashSet<>();
    private final File path;
    private final RandomAccessFile handle;
    private final FileLock lock;
    private boolean closed;

    private ProfileLease(File path, RandomAccessFile handle, FileLock lock) {
        this.path = path;
        this.handle = handle;
        this.lock = lock;
    }

    public static synchronized ProfileLease acquire(File workspace) throws IOException {
        File root = workspace.getCanonicalFile();
        if (!root.isDirectory()) throw new IOException("workspace missing");
        File path = new File(root, ".vetroff-profile.lock");
        if (!path.getCanonicalFile().equals(path)) {
            throw new IOException("unexpected lock path");
        }
        // Do not open a second channel for the same lock in this JVM:
        // on POSIX, closing it can release an existing process lock.
        if (ACTIVE.contains(path)) throw new IOException("workspace already leased");
        RandomAccessFile handle = new RandomAccessFile(path, "rw");
        boolean success = false;
        try {
            FileLock lock;
            try {
                lock = handle.getChannel().tryLock();
            } catch (OverlappingFileLockException ex) {
                throw new IOException("workspace already leased", ex);
            }
            if (lock == null) throw new IOException("workspace already leased");
            ProfileLease lease = new ProfileLease(path, handle, lock);
            ACTIVE.add(path);
            success = true;
            return lease;
        } finally {
            if (!success) handle.close();
        }
    }

    @Override public void close() throws IOException {
        synchronized (ProfileLease.class) {
            if (closed) return;
            closed = true;
            try {
                try {
                    lock.release();
                } finally {
                    handle.close();
                }
            } finally {
                // On an ambiguous close failure keep the registry entry.
                if (!handle.getChannel().isOpen()) ACTIVE.remove(path);
            }
        }
    }
}
