package com.anobyt.mts.dto;

import com.anobyt.mts.dto.validation.ValidEmail;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record PasswordLoginRequest(@ValidEmail String email, @NotBlank @Size(max = 128) String password) {
}
