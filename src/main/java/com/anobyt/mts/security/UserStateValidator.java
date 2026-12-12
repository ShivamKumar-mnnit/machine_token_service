package com.anobyt.mts.security;

import com.anobyt.mts.entity.User;
import com.anobyt.mts.repository.UserRepository;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

/**
 * Rejects otherwise-valid access tokens when the user no longer exists, is disabled, or changed
 * their password after the token was issued.
 */
@Component
public class UserStateValidator implements OAuth2TokenValidator<Jwt> {

    private final UserRepository userRepository;

    public UserStateValidator(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        Optional<User> user;
        try {
            user = userRepository.findById(UUID.fromString(jwt.getSubject()));
        } catch (IllegalArgumentException | NullPointerException e) {
            return failure("Invalid token subject");
        }
        if (user.isEmpty() || !user.get().isActive()) {
            return failure("User is not active");
        }
        Instant changedAt = user.get().getPasswordChangedAt();
        Instant issuedAt = jwt.getIssuedAt();
        if (changedAt != null && issuedAt != null && issuedAt.isBefore(changedAt.truncatedTo(ChronoUnit.SECONDS))) {
            return failure("Token was issued before the last password change");
        }
        return OAuth2TokenValidatorResult.success();
    }

    private static OAuth2TokenValidatorResult failure(String description) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, description, null));
    }
}
