package com.anobyt.mts.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.UUID;

/** Signup data held until the email OTP is verified; then a real {@link User} is created. */
@Document("pending_signups")
public class PendingSignup {

    @Id
    private UUID id = UUID.randomUUID();

    @Indexed(unique = true)
    private String email;

    private String name;

    private String passwordHash;

    @Indexed(expireAfter = "0s")
    private Instant expiresAt;

    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
}
