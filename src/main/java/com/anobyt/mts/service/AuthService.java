package com.anobyt.mts.service;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.dto.AuthResponse;
import com.anobyt.mts.dto.SignupRequest;
import com.anobyt.mts.entity.OtpPurpose;
import com.anobyt.mts.entity.PendingSignup;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.repository.PendingSignupRepository;
import com.anobyt.mts.repository.UserRepository;
import com.anobyt.mts.service.email.EmailService;
import com.anobyt.mts.util.ClientInfo;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Optional;

import static com.anobyt.mts.util.EmailNormalizer.normalize;

/** Method 1 (email + password, with OTP-verified signup) and Method 2 (email OTP login). */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PendingSignupRepository pendingSignupRepository;
    private final OtpService otpService;
    private final EmailService emailService;
    private final RefreshTokenService refreshTokenService;
    private final PasswordEncoder passwordEncoder;
    private final AppProperties props;
    /** Used to spend the same hashing time whether or not the account exists (timing-attack mitigation). */
    private final String dummyPasswordHash;

    public AuthService(UserRepository userRepository, PendingSignupRepository pendingSignupRepository,
                       OtpService otpService, EmailService emailService, RefreshTokenService refreshTokenService,
                       PasswordEncoder passwordEncoder, AppProperties props) {
        this.userRepository = userRepository;
        this.pendingSignupRepository = pendingSignupRepository;
        this.otpService = otpService;
        this.emailService = emailService;
        this.refreshTokenService = refreshTokenService;
        this.passwordEncoder = passwordEncoder;
        this.props = props;
        this.dummyPasswordHash = passwordEncoder.encode("dummy-password-for-timing");
    }

    // ---------------------------------------------------------------- signup

    /** Step 1: validate, store the signup as pending and email a verification OTP. No user is created yet. */
    public void startSignup(SignupRequest request) {
        String email = normalize(request.email());
        if (userRepository.existsByEmail(email)) {
            throw ApiException.conflict("EMAIL_ALREADY_REGISTERED", "An account with this email already exists");
        }
        PendingSignup pending = pendingSignupRepository.findByEmail(email).orElseGet(PendingSignup::new);
        pending.setEmail(email);
        pending.setName(request.name().strip());
        pending.setPasswordHash(passwordEncoder.encode(request.password()));
        pending.setExpiresAt(Instant.now().plus(props.signup().pendingTtl()));
        pendingSignupRepository.save(pending);

        String code = otpService.issue(email, OtpPurpose.SIGNUP);
        emailService.sendOtp(email, OtpPurpose.SIGNUP, code, otpService.ttl());
    }

    public void resendSignupOtp(String rawEmail) {
        String email = normalize(rawEmail);
        findActivePendingSignup(email);
        String code = otpService.issue(email, OtpPurpose.SIGNUP);
        emailService.sendOtp(email, OtpPurpose.SIGNUP, code, otpService.ttl());
    }

    /** Step 2: verify the OTP, then create the active, email-verified user and sign them in. */
    public AuthResponse completeSignup(String rawEmail, String otp, ClientInfo client) {
        String email = normalize(rawEmail);
        PendingSignup pending = findActivePendingSignup(email);
        otpService.verify(email, OtpPurpose.SIGNUP, otp);
        if (userRepository.existsByEmail(email)) {
            pendingSignupRepository.delete(pending);
            throw ApiException.conflict("EMAIL_ALREADY_REGISTERED", "An account with this email already exists");
        }

        User user = new User();
        user.setName(pending.getName());
        user.setEmail(email);
        user.setPasswordHash(pending.getPasswordHash());
        user.setEmailVerified(true);
        user.setPasswordChangedAt(Instant.now());
        try {
            userRepository.insert(user);
        } catch (DuplicateKeyException e) {
            throw ApiException.conflict("EMAIL_ALREADY_REGISTERED", "An account with this email already exists");
        } finally {
            pendingSignupRepository.delete(pending);
        }

        return refreshTokenService.issueTokens(user, client);
    }

    private PendingSignup findActivePendingSignup(String email) {
        PendingSignup pending = pendingSignupRepository.findByEmail(email)
                .orElseThrow(() -> ApiException.badRequest("SIGNUP_NOT_FOUND", "No pending signup for this email. Please sign up again"));
        if (pending.getExpiresAt().isBefore(Instant.now())) {
            throw ApiException.badRequest("SIGNUP_EXPIRED", "Your signup has expired. Please sign up again");
        }
        return pending;
    }

    // ---------------------------------------------------------------- password login

    public AuthResponse loginWithPassword(String rawEmail, String password, ClientInfo client) {
        String email = normalize(rawEmail);
        Optional<User> found = userRepository.findByEmail(email);
        if (found.isEmpty() || !found.get().hasPassword()) {
            passwordEncoder.matches(password, dummyPasswordHash);
            throw invalidCredentials();
        }
        User user = found.get();
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            throw invalidCredentials();
        }
        if (passwordEncoder.upgradeEncoding(user.getPasswordHash())) {
            user.setPasswordHash(passwordEncoder.encode(password));
            userRepository.save(user);
        }
        return refreshTokenService.issueTokens(user, client);
    }

    private static ApiException invalidCredentials() {
        return ApiException.unauthorized("INVALID_CREDENTIALS", "Invalid email or password");
    }

    // ---------------------------------------------------------------- email OTP login

    /**
     * Sends a login OTP if a verified, active account exists. Always succeeds from the caller's point
     * of view so the endpoint cannot be used to discover registered emails. Works for accounts
     * without a password (e.g. created through Google/GitHub).
     */
    public void requestLoginOtp(String rawEmail) {
        String email = normalize(rawEmail);
        userRepository.findByEmail(email)
                .filter(u -> u.isActive() && u.isEmailVerified())
                .flatMap(u -> otpService.tryIssue(email, OtpPurpose.LOGIN))
                .ifPresent(code -> emailService.sendOtp(email, OtpPurpose.LOGIN, code, otpService.ttl()));
    }

    public AuthResponse loginWithOtp(String rawEmail, String otp, ClientInfo client) {
        String email = normalize(rawEmail);
        otpService.verify(email, OtpPurpose.LOGIN, otp);
        User user = userRepository.findByEmail(email)
                .filter(User::isEmailVerified)
                .orElseThrow(() -> ApiException.badRequest("INVALID_OTP", "The code is invalid or has expired"));
        return refreshTokenService.issueTokens(user, client);
    }
}
