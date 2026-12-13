package com.anobyt.mts.dto;

import com.anobyt.mts.entity.Role;
import jakarta.validation.constraints.NotNull;

public record ChangeRoleRequest(@NotNull Role role) {
}
