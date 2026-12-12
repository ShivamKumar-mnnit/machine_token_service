package com.anobyt.mts.controller;

import com.anobyt.mts.dto.TokenVerificationResponse;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Endpoints used by downstream services to authenticate requests. */
@RestController
public class TokenController {

    private final Map<String, Object> publicJwks;

    public TokenController(RSAKey jwtSigningKey) {
        this.publicJwks = new JWKSet(jwtSigningKey.toPublicJWK()).toJSONObject();
    }

    /**
     * Send {@code Authorization: <token>} (or {@code Bearer <token>}). Returns 200 with the user's
     * identity if the token is valid and the user is active, otherwise 401.
     */
    @GetMapping("/api/v1/auth/verify")
    public TokenVerificationResponse verify(@AuthenticationPrincipal Jwt jwt) {
        List<String> roles = jwt.getClaimAsStringList("roles");
        return new TokenVerificationResponse(true, UUID.fromString(jwt.getSubject()),
                jwt.getClaimAsString("email"), jwt.getClaimAsString("name"),
                roles == null ? List.of() : roles, jwt.getIssuedAt(), jwt.getExpiresAt());
    }

    /** Public signing keys so services can verify access tokens locally without calling this service. */
    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(Duration.ofMinutes(15)).cachePublic()).body(publicJwks);
    }
}
