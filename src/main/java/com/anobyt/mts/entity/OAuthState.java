package com.anobyt.mts.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.UUID;

/** Server-side record of an in-flight OAuth authorization request (CSRF state, PKCE verifier, OIDC nonce). */
@Document("oauth_states")
public class OAuthState {

    @Id
    private UUID id = UUID.randomUUID();

    @Indexed(unique = true)
    private String stateHash;

    private AuthProvider provider;

    private OAuthFlowMode mode;

    /** Set only for LINK mode: the already-authenticated user the identity will be linked to. */
    private UUID userId;

    private String nonce;

    private String codeVerifier;

    @Indexed(expireAfter = "0s")
    private Instant expiresAt;

    private Instant createdAt = Instant.now();

    protected OAuthState() {
    }

    public OAuthState(String stateHash, AuthProvider provider, OAuthFlowMode mode, UUID userId,
                      String nonce, String codeVerifier, Instant expiresAt) {
        this.stateHash = stateHash;
        this.provider = provider;
        this.mode = mode;
        this.userId = userId;
        this.nonce = nonce;
        this.codeVerifier = codeVerifier;
        this.expiresAt = expiresAt;
    }

    public UUID getId() { return id; }
    public String getStateHash() { return stateHash; }
    public AuthProvider getProvider() { return provider; }
    public OAuthFlowMode getMode() { return mode; }
    public UUID getUserId() { return userId; }
    public String getNonce() { return nonce; }
    public String getCodeVerifier() { return codeVerifier; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
}
