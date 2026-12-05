package com.vetroff.androidhost;

import java.util.Objects;

/** Worker-owned resource acquisition with conservative ambiguous-start handling. */
final class OwnedResourceStage<T> implements SessionController.Stage {
    interface Factory<T> {
        T open() throws Exception;
    }

    interface Release<T> {
        void close(T value) throws Exception;
    }

    private final Factory<T> factory;
    private final Release<T> release;
    private final boolean requireConfirmation;
    private T value;
    private boolean attempted;
    private boolean ambiguous;

    OwnedResourceStage(Factory<T> factory, Release<T> release, boolean requireConfirmation) {
        this.factory = Objects.requireNonNull(factory);
        this.release = Objects.requireNonNull(release);
        this.requireConfirmation = requireConfirmation;
    }

    @Override public void start() throws Exception {
        if (attempted) {
            throw new IllegalStateException("Resource already attempted");
        }
        attempted = true;
        ambiguous = requireConfirmation;
        value = factory.open();
        if (value == null) {
            throw new IllegalStateException("Resource not acquired");
        }
        ambiguous = false;
    }

    T get() {
        if (value == null) {
            throw new IllegalStateException("Resource not owned");
        }
        return value;
    }

    @Override public void stop() throws Exception {
        if (ambiguous) {
            throw new IllegalStateException("Resource cleanup unconfirmed");
        }
        if (value != null) {
            T owned = value;
            value = null;
            release.close(owned);
        }
    }
}
