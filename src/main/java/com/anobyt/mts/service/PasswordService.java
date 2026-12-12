package com.anobyt.mts.service;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.dto.PasswordResetTokenResponse;
import com.anobyt.mts.entity.OneTimeTokenPurpose;
import com.anobyt.mts.entity.OtpPurpose;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.repository.UserRepository;
import com.anobyt.mts.service.email.EmailService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;

import static com.anobyt.mts.util.EmailNormalizer.normalize;

/**
 * Forgot password / set password. Because the flow proves ownership of the email via OTP, it also
 * lets users who signed up with Google or GitHub set a password for the first time.
 */
@Service
public class PasswordService {

    private static final Logger log = LoggerFactory.getLogger(PasswordService.class);

    private final UserRepository userRepository;
    private final OtpService otpService;
    private final OneTimeTokenService oneTimeTokenService;
    private final RefreshTokenService refreshTokenService;
    private final EmailService emailService;
    private final PasswordEncoder passwordEncoder;
    private final AppProperties props;

    public PasswordService(UserRepository userRepository, OtpService otpService, OneTimeTokenService oneTimeTokenService,
                           RefreshTokenService refreshTokenService, EmailService emailService,
                           PasswordEncoder passwordEncoder, AppProperties props) {
        this.userRepository = userRepository;
        this.otpService = otpService;
        this.oneTimeTokenService = oneTimeTokenService;
        this.refreshTokenService = refreshTokenService;
        this.emailService = emailService;
        this.passwordEncoder = passwordEncoder;
        this.props = props;
    }

    /** Step 1: email a PASSWORD_RESET OTP if the account exists. Never reveals whether it does. */
    public void requestReset(String rawEmail) {
        String email = normalize(rawEmail);
        userRepository.findByEmail(email)
                .filter(User::isActive)
                .flatMap(u -> otpService.tryIssue(email, OtpPurpose.PASSWORD_RESET))
                .ifPresent(code -> emailService.sendOtp(email, OtpPurpose.PASSWORD_RESET, code, otpService.ttl()));
    }

    /** Step 2: verify the OTP and hand out a short-lived, single-use reset token. */
    public PasswordResetTokenResponse verifyResetOtp(String rawEmail, String otp) {
        String email = normalize(rawEmail);
        otpService.verify(email, OtpPurpose.PASSWORD_RESET, otp);
        User user = userRepository.findByEmail(email)
                .filter(User::isActive)
                .orElseThrow(() -> ApiException.badRequest("INVALID_OTP", "The code is invalid or has expired"));
        String token = oneTimeTokenService.create(user.getId(), OneTimeTokenPurpose.PASSWORD_RESET,
                props.passwordReset().tokenTtl());
        return new PasswordResetTokenResponse(token, props.passwordReset().tokenTtl().toSeconds());
    }

    /** Step 3: set the new password, sign out every session and notify the user. */
    public void resetPassword(String resetToken, String newPassword) {
        User user = oneTimeTokenService.consume(resetToken, OneTimeTokenPurpose.PASSWORD_RESET)
                .flatMap(userRepository::findById)
                .filter(User::isActive)
                .orElseThrow(() -> ApiException.badRequest("INVALID_RESET_TOKEN", "The reset link is invalid or has expired"));

        user.setPasswordHash(passwordEncoder.encode(newPassword));
        user.setPasswordChangedAt(Instant.now());
        user.setEmailVerified(true); // ownership was just proven via OTP
        userRepository.save(user);
        long revoked = refreshTokenService.revokeAllForUser(user.getId());
        log.info("Password changed for user {}; revoked {} refresh tokens", user.getId(), revoked);

        // The password is already saved; a mail failure must not turn this into an error response.
        try {
            emailService.sendPasswordChanged(user.getEmail(), user.getName());
        } catch (RuntimeException e) {
            log.error("Failed to send password-changed notification to user {}", user.getId(), e);
        }
    }
}
