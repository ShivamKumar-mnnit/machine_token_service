package com.anobyt.mts.entity;

import java.util.Locale;
import java.util.Optional;

public enum AuthProvider {
    GOOGLE, GITHUB;

    /** Lower-case name used in URLs, e.g. /oauth2/google/authorize. */
    public String pathName() {
        return name().toLowerCase(Locale.ROOT);
    }

    public static Optional<AuthProvider> fromPath(String value) {
        for (AuthProvider p : values()) {
            if (p.pathName().equalsIgnoreCase(value)) {
                return Optional.of(p);
            }
        }
        return Optional.empty();
    }
}
