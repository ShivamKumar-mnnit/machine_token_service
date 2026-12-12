package com.anobyt.mts.controller;

import com.anobyt.mts.dto.EmailRequest;
import com.anobyt.mts.dto.MessageResponse;
import com.anobyt.mts.dto.OtpVerifyRequest;
import com.anobyt.mts.dto.PasswordResetTokenResponse;
import com.anobyt.mts.dto.ResetPasswordRequest;
import com.anobyt.mts.service.PasswordService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/** Forgot password / set password (also used by Google/GitHub users to add a password). */
@RestController
@RequestMapping("/api/v1/auth/password")
public class PasswordController {

    private final PasswordService passwordService;

    public PasswordController(PasswordService passwordService) {
        this.passwordService = passwordService;
    }

    @PostMapping("/forgot")
    public ResponseEntity<MessageResponse> forgot(@Valid @RequestBody EmailRequest request) {
        passwordService.requestReset(request.email());
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(new MessageResponse("If an account exists for this email, a code has been sent"));
    }

    @PostMapping("/forgot/verify")
    public PasswordResetTokenResponse verify(@Valid @RequestBody OtpVerifyRequest request) {
        return passwordService.verifyResetOtp(request.email(), request.otp());
    }

    @PostMapping("/reset")
    public MessageResponse reset(@Valid @RequestBody ResetPasswordRequest request) {
        passwordService.resetPassword(request.resetToken(), request.newPassword());
        return new MessageResponse("Password updated. Please sign in again");
    }
}
