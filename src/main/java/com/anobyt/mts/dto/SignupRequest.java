package com.anobyt.mts.dto;

import com.anobyt.mts.dto.validation.StrongPassword;
import com.anobyt.mts.dto.validation.ValidEmail;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.Objects;

public record SignupRequest(
        @NotBlank @Size(max = 100) String name,
        @ValidEmail String email,
        @NotBlank @StrongPassword String password,
        @NotBlank String confirmPassword) {

    @AssertTrue(message = "Passwords do not match")
    public boolean isPasswordConfirmed() {
        return Objects.equals(password, confirmPassword);
    }
}
