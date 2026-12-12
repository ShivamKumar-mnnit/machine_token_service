package com.anobyt.mts.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.List;

@ConfigurationProperties(prefix = "app")
public record AppProperties(
        String issuer,
        Jwt jwt,
        Otp otp,
        Signup signup,
        PasswordReset passwordReset,
        OAuth oauth,
        Cors cors,
        Mail mail) {

    public record Jwt(String privateKey, String keyId, String audience,
                      Duration accessTokenTtl, Duration refreshTokenTtl) {
    }

    public record Otp(String secret, Duration ttl, int maxAttempts, Duration resendCooldown) {
    }

    public record Signup(Duration pendingTtl) {
    }

    public record PasswordReset(Duration tokenTtl) {
    }

    public record OAuth(Duration stateTtl, Duration loginCodeTtl, String frontendRedirectUrl,
                        Provider google, Provider github) {
    }

    public record Provider(String clientId, String clientSecret, String redirectUri) {
        public boolean isConfigured() {
            return clientId != null && !clientId.isBlank() && clientSecret != null && !clientSecret.isBlank();
        }
    }

    public record Cors(List<String> allowedOrigins) {
    }

    public record Mail(String mode, String from, String fromName) {
    }
}
