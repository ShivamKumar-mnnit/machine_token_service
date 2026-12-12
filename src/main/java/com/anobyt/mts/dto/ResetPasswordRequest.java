package com.anobyt.mts.dto;

import com.anobyt.mts.dto.validation.StrongPassword;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;

import java.util.Objects;

public record ResetPasswordRequest(
        @NotBlank String resetToken,
        @NotBlank @StrongPassword String newPassword,
        @NotBlank String confirmPassword) {

    @AssertTrue(message = "Passwords do not match")
    public boolean isPasswordConfirmed() {
        return Objects.equals(newPassword, confirmPassword);
    }
}
