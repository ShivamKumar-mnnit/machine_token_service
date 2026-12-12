package com.anobyt.mts.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.UUID;

/**
 * A refresh-token session. Tokens are rotated on every use; all tokens descending from the same
 * login share a {@code familyId} so that reuse of a rotated token can revoke the whole chain.
 */
@Document("refresh_tokens")
public class RefreshToken {

    @Id
    private UUID id = UUID.randomUUID();

    @Indexed
    private UUID userId;

    /** SHA-256 of the raw token; the raw token is only ever returned to the client. */
    @Indexed(unique = true)
    private String tokenHash;

    @Indexed
    private UUID familyId;

    /** Kept 7 days past expiry so reuse attempts can still be detected and logged, then auto-deleted. */
    @Indexed(expireAfter = "7d")
    private Instant expiresAt;

    private Instant revokedAt;

    private UUID replacedById;

    private String userAgent;

    private String ipAddress;

    private Instant createdAt = Instant.now();

    protected RefreshToken() {
    }

    public RefreshToken(UUID userId, String tokenHash, UUID familyId, Instant expiresAt, String userAgent, String ipAddress) {
        this(UUID.randomUUID(), userId, tokenHash, familyId, expiresAt, userAgent, ipAddress);
    }

    public RefreshToken(UUID id, UUID userId, String tokenHash, UUID familyId, Instant expiresAt, String userAgent, String ipAddress) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.familyId = familyId;
        this.expiresAt = expiresAt;
        this.userAgent = userAgent;
        this.ipAddress = ipAddress;
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public String getTokenHash() { return tokenHash; }
    public UUID getFamilyId() { return familyId; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public UUID getReplacedById() { return replacedById; }
    public String getUserAgent() { return userAgent; }
    public String getIpAddress() { return ipAddress; }
    public Instant getCreatedAt() { return createdAt; }
}
