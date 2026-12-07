package org.vetroff.necko.bootstrap;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Private one-shot loader for immutable app-owned artifacts. The caller
 * supplies a trusted ordered manifest; all files are checked before the
 * first native load. Loading does not establish Gecko JNI/XRE state.
 */
public final class VerifiedRuntimeLoader {
    public static final class Library {
        public final String name;
        public final String sha256;

        public Library(String name, String sha256) {
            this.name = Objects.requireNonNull(name);
            this.sha256 = Objects.requireNonNull(sha256);
        }
    }

    interface LoadAction {
        void load(String absolutePath);
    }

    private boolean attempted;

    public void load(File directory, List<Library> orderedLibraries,
                     String archiveName, String archiveDigest) throws IOException {
        loadChecked(directory, orderedLibraries, archiveName, archiveDigest, System::load);
    }

    synchronized void loadChecked(File directory, List<Library> orderedLibraries,
                                  String archiveName, String archiveDigest,
                                  LoadAction action) throws IOException {
        if (attempted) throw new IllegalStateException("loader attempt consumed");
        List<Library> libraries = new ArrayList<>(orderedLibraries);
        if (libraries.isEmpty()) throw new IOException("empty library manifest");
        Set<String> names = new HashSet<>();
        names.add(archiveName);
        RuntimeArtifactVerifier.verify(directory, archiveName, archiveDigest, false);
        List<File> verified = new ArrayList<>();
        for (Library library : libraries) {
            if (library == null || !library.name.endsWith(".so")
                    || !names.add(library.name)) {
                throw new IOException("invalid or duplicate library");
            }
            verified.add(RuntimeArtifactVerifier.verify(
                    directory, library.name, library.sha256, true));
        }
        Objects.requireNonNull(action);
        // Any partial native load is terminal: do not retry or unload.
        attempted = true;
        for (File file : verified) action.load(file.getPath());
    }
}
