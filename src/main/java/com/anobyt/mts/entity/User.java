package com.anobyt.mts.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.UUID;

@Document("users")
public class User {

    @Id
    private UUID id = UUID.randomUUID();

    private String name;

    /** Always stored lower-case and trimmed. */
    @Indexed(unique = true)
    private String email;

    /** Null for users who only signed in with Google/GitHub and never set a password. */
    private String passwordHash;

    private boolean emailVerified;

    private UserStatus status = UserStatus.ACTIVE;

    private Role role = Role.USER;

    private Instant passwordChangedAt;

    private Instant createdAt = Instant.now();

    /** Maintained by {@link com.anobyt.mts.config.MongoTimestampListener}. */
    private Instant updatedAt = createdAt;

    public boolean isActive() {
        return status == UserStatus.ACTIVE;
    }

    public boolean hasPassword() {
        return passwordHash != null;
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }
    public boolean isEmailVerified() { return emailVerified; }
    public void setEmailVerified(boolean emailVerified) { this.emailVerified = emailVerified; }
    public UserStatus getStatus() { return status; }
    public void setStatus(UserStatus status) { this.status = status; }
    public Role getRole() { return role; }
    public void setRole(Role role) { this.role = role; }
    public Instant getPasswordChangedAt() { return passwordChangedAt; }
    public void setPasswordChangedAt(Instant passwordChangedAt) { this.passwordChangedAt = passwordChangedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
