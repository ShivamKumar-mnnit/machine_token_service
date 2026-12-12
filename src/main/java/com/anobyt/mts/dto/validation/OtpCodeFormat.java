package com.anobyt.mts.dto.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import jakarta.validation.ReportAsSingleViolation;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

import java.lang.annotation.*;

@Documented
@NotBlank
@Pattern(regexp = "^\\d{6}$")
@ReportAsSingleViolation
@Constraint(validatedBy = {})
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface OtpCodeFormat {

    String message() default "OTP must be a 6-digit code";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};
}
