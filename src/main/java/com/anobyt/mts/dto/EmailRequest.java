package com.anobyt.mts.dto;

import com.anobyt.mts.dto.validation.ValidEmail;

public record EmailRequest(@ValidEmail String email) {
}
