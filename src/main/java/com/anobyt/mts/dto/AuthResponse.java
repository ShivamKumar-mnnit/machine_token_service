package com.anobyt.mts.dto;

/** Returned after any successful login: send {@code accessToken} as the Authorization header. */
public record AuthResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        String refreshToken,
        long refreshExpiresIn,
        UserSummary user) {
}
