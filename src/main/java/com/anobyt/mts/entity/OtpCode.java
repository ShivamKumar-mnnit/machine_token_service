package com.anobyt.mts.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.CompoundIndex;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.UUID;

@Document("otp_codes")
@CompoundIndex(name = "idx_email_purpose_created", def = "{'email': 1, 'purpose': 1, 'createdAt': -1}")
public class OtpCode {

    @Id
    private UUID id = UUID.randomUUID();

    private String email;

    private OtpPurpose purpose;

    /** HMAC of the code; the plain code is never stored. */
    private String codeHash;

    /** MongoDB TTL index removes the document automatically once expired. */
    @Indexed(expireAfter = "0s")
    private Instant expiresAt;

    private int attempts;

    private Instant consumedAt;

    private Instant createdAt = Instant.now();

    protected OtpCode() {
    }

    public OtpCode(String email, OtpPurpose purpose, String codeHash, Instant expiresAt) {
        this.email = email;
        this.purpose = purpose;
        this.codeHash = codeHash;
        this.expiresAt = expiresAt;
    }

    public UUID getId() { return id; }
    public String getEmail() { return email; }
    public OtpPurpose getPurpose() { return purpose; }
    public String getCodeHash() { return codeHash; }
    public Instant getExpiresAt() { return expiresAt; }
    public int getAttempts() { return attempts; }
    public Instant getConsumedAt() { return consumedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
