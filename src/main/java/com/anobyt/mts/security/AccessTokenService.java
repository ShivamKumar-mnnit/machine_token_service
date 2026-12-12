package com.anobyt.mts.security;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.entity.User;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Creates signed RS256 access tokens (JWT). */
@Service
public class AccessTokenService {

    public static final String CLAIM_TOKEN_USE = "token_use";
    public static final String TOKEN_USE_ACCESS = "access";
    public static final String CLAIM_ROLES = "roles";

    private final JwtEncoder encoder;
    private final AppProperties props;
    private final String keyId;

    public AccessTokenService(JwtEncoder encoder, AppProperties props, RSAKey jwtSigningKey) {
        this.encoder = encoder;
        this.props = props;
        this.keyId = jwtSigningKey.getKeyID();
    }

    public IssuedAccessToken create(User user) {
        Instant now = Instant.now();
        Instant expiresAt = now.plus(props.jwt().accessTokenTtl());
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(props.issuer())
                .subject(user.getId().toString())
                .audience(List.of(props.jwt().audience()))
                .issuedAt(now)
                .expiresAt(expiresAt)
                .id(UUID.randomUUID().toString())
                .claim("email", user.getEmail())
                .claim("name", user.getName())
                .claim(CLAIM_ROLES, List.of(user.getRole().name()))
                .claim(CLAIM_TOKEN_USE, TOKEN_USE_ACCESS)
                .build();
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(keyId).type("JWT").build();
        String token = encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new IssuedAccessToken(token, expiresAt);
    }

    public record IssuedAccessToken(String value, Instant expiresAt) {
    }
}
