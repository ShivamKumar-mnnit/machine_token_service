package com.anobyt.mts.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record UserProfileResponse(
        UUID id,
        String name,
        String email,
        boolean emailVerified,
        boolean hasPassword,
        String status,
        List<String> roles,
        List<LinkedIdentity> linkedProviders,
        Instant createdAt) {

    public record LinkedIdentity(String provider, String email, Instant linkedAt) {
    }
}
