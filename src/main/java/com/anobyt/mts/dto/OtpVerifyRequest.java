package com.anobyt.mts.dto;

import com.anobyt.mts.dto.validation.OtpCodeFormat;
import com.anobyt.mts.dto.validation.ValidEmail;

public record OtpVerifyRequest(@ValidEmail String email, @OtpCodeFormat String otp) {
}
