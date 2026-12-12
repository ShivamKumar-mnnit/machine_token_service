package com.anobyt.mts.oauth;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.entity.AuthProvider;
import com.anobyt.mts.exception.OAuthFlowException;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Google Sign-In via OAuth 2.0 authorization code flow + OpenID Connect, with PKCE and nonce.
 * The ID token's signature (Google JWKS), issuer, audience, expiry and nonce are all validated.
 */
@Component
public class GoogleOAuthClient implements OAuthProviderClient {

    static final String AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
    static final String TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
    static final String JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs";
    static final Set<String> ISSUERS = Set.of("https://accounts.google.com", "accounts.google.com");

    private final AppProperties.Provider config;
    private final RestClient restClient;
    private volatile JwtDecoder idTokenDecoder;

    public GoogleOAuthClient(AppProperties props, RestClient oauthRestClient) {
        this.config = props.oauth().google();
        this.restClient = oauthRestClient;
    }

    @Override
    public AuthProvider provider() {
        return AuthProvider.GOOGLE;
    }

    @Override
    public boolean isConfigured() {
        return config != null && config.isConfigured();
    }

    @Override
    public String authorizationUrl(String state, String nonce, String codeChallenge) {
        return UriComponentsBuilder.fromUriString(AUTHORIZATION_ENDPOINT)
                .queryParam("client_id", config.clientId())
                .queryParam("redirect_uri", config.redirectUri())
                .queryParam("response_type", "code")
                .queryParam("scope", "openid email profile")
                .queryParam("state", state)
                .queryParam("nonce", nonce)
                .queryParam("code_challenge", codeChallenge)
                .queryParam("code_challenge_method", "S256")
                .queryParam("prompt", "select_account")
                .encode()
                .build()
                .toUriString();
    }

    @Override
    @SuppressWarnings("unchecked")
    public ProviderUser fetchUser(String code, String codeVerifier, String expectedNonce) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("client_id", config.clientId());
        form.add("client_secret", config.clientSecret());
        form.add("redirect_uri", config.redirectUri());
        form.add("code_verifier", codeVerifier);

        Map<String, Object> tokenResponse;
        try {
            tokenResponse = restClient.post().uri(TOKEN_ENDPOINT)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .accept(MediaType.APPLICATION_JSON)
                    .body(form)
                    .retrieve()
                    .body(Map.class);
        } catch (RestClientException e) {
            throw new OAuthFlowException("provider_error", "Google token exchange failed", e);
        }
        Object idToken = tokenResponse == null ? null : tokenResponse.get("id_token");
        if (!(idToken instanceof String idTokenValue)) {
            throw new OAuthFlowException("provider_error", "Google did not return an ID token");
        }

        Jwt jwt;
        try {
            jwt = decoder().decode(idTokenValue);
        } catch (JwtException e) {
            throw new OAuthFlowException("invalid_id_token", "Google ID token validation failed: " + e.getMessage(), e);
        }
        if (expectedNonce == null || !expectedNonce.equals(jwt.getClaimAsString("nonce"))) {
            throw new OAuthFlowException("invalid_id_token", "Google ID token nonce mismatch");
        }
        return new ProviderUser(jwt.getSubject(), jwt.getClaimAsString("email"),
                isTrue(jwt.getClaims().get("email_verified")), jwt.getClaimAsString("name"));
    }

    private JwtDecoder decoder() {
        JwtDecoder d = idTokenDecoder;
        if (d == null) {
            synchronized (this) {
                if (idTokenDecoder == null) {
                    NimbusJwtDecoder nimbus = NimbusJwtDecoder.withJwkSetUri(JWKS_URI).build();
                    OAuth2TokenValidator<Jwt> issuer = jwt -> ISSUERS.contains(jwt.getClaimAsString(JwtClaimNames.ISS))
                            ? OAuth2TokenValidatorResult.success()
                            : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Invalid issuer", null));
                    OAuth2TokenValidator<Jwt> audience = new JwtClaimValidator<List<String>>(JwtClaimNames.AUD,
                            aud -> aud != null && aud.contains(config.clientId()));
                    nimbus.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), issuer, audience));
                    idTokenDecoder = nimbus;
                }
                d = idTokenDecoder;
            }
        }
        return d;
    }

    private static boolean isTrue(Object value) {
        return value instanceof Boolean b ? b : "true".equalsIgnoreCase(String.valueOf(value));
    }
}
