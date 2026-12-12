package com.anobyt.mts.controller;

import com.anobyt.mts.dto.*;
import com.anobyt.mts.security.CurrentUser;
import com.anobyt.mts.service.AuthService;
import com.anobyt.mts.service.RefreshTokenService;
import com.anobyt.mts.util.ClientInfo;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

/** Method 1 (email + password) and Method 2 (email OTP), plus token refresh and logout. */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private static final String OTP_SENT_IF_EXISTS = "If an account exists for this email, a code has been sent";

    private final AuthService authService;
    private final RefreshTokenService refreshTokenService;

    public AuthController(AuthService authService, RefreshTokenService refreshTokenService) {
        this.authService = authService;
        this.refreshTokenService = refreshTokenService;
    }

    // ---- Signup (email + password, verified by OTP)

    @PostMapping("/signup")
    public ResponseEntity<MessageResponse> signup(@Valid @RequestBody SignupRequest request) {
        authService.startSignup(request);
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(new MessageResponse("Verification code sent to your email"));
    }

    @PostMapping("/signup/resend-otp")
    public ResponseEntity<MessageResponse> resendSignupOtp(@Valid @RequestBody EmailRequest request) {
        authService.resendSignupOtp(request.email());
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(new MessageResponse("Verification code sent to your email"));
    }

    @PostMapping("/signup/verify")
    public ResponseEntity<AuthResponse> verifySignup(@Valid @RequestBody OtpVerifyRequest request, HttpServletRequest http) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(authService.completeSignup(request.email(), request.otp(), ClientInfo.from(http)));
    }

    // ---- Login with password

    @PostMapping("/login/password")
    public AuthResponse loginWithPassword(@Valid @RequestBody PasswordLoginRequest request, HttpServletRequest http) {
        return authService.loginWithPassword(request.email(), request.password(), ClientInfo.from(http));
    }

    // ---- Login with email OTP

    @PostMapping("/login/otp/request")
    public ResponseEntity<MessageResponse> requestLoginOtp(@Valid @RequestBody EmailRequest request) {
        authService.requestLoginOtp(request.email());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(new MessageResponse(OTP_SENT_IF_EXISTS));
    }

    @PostMapping("/login/otp/verify")
    public AuthResponse verifyLoginOtp(@Valid @RequestBody OtpVerifyRequest request, HttpServletRequest http) {
        return authService.loginWithOtp(request.email(), request.otp(), ClientInfo.from(http));
    }

    // ---- Session management

    @PostMapping("/token/refresh")
    public AuthResponse refresh(@Valid @RequestBody RefreshTokenRequest request, HttpServletRequest http) {
        return refreshTokenService.refresh(request.refreshToken(), ClientInfo.from(http));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@Valid @RequestBody RefreshTokenRequest request) {
        refreshTokenService.revoke(request.refreshToken());
        return ResponseEntity.noContent().build();
    }

    /** Signs the current user out of every device. Requires an access token. */
    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(@AuthenticationPrincipal Jwt jwt) {
        refreshTokenService.revokeAllForUser(CurrentUser.id(jwt));
        return ResponseEntity.noContent().build();
    }
}
