package com.anobyt.mts.dto;

import java.util.List;
import java.util.UUID;

public record UserSummary(UUID id, String name, String email, boolean emailVerified, List<String> roles) {
}
