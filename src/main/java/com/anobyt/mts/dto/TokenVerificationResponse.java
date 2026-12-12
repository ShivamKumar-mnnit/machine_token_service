package com.anobyt.mts.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Returned by GET /api/v1/auth/verify to downstream services when the token is valid. */
public record TokenVerificationResponse(
        boolean active,
        UUID userId,
        String email,
        String name,
        List<String> roles,
        Instant issuedAt,
        Instant expiresAt) {
}
