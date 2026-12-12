package com.anobyt.mts.dto.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import jakarta.validation.ReportAsSingleViolation;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.lang.annotation.*;

/** Required, well-formed email with a dotted domain (e.g. user@example.com). */
@Documented
@NotBlank
@Size(max = 320)
@Email(regexp = "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")
@ReportAsSingleViolation
@Constraint(validatedBy = {})
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidEmail {

    String message() default "A valid email address is required";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};
}
