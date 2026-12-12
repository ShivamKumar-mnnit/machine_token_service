package com.anobyt.mts.dto;

public record PasswordResetTokenResponse(String resetToken, long expiresIn) {
}
