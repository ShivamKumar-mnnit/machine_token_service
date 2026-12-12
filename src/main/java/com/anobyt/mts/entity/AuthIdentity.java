package com.anobyt.mts.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.CompoundIndex;
import org.springframework.data.mongodb.core.index.CompoundIndexes;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.UUID;

/** A Google/GitHub identity linked to a user. The provider subject (not the email) is the stable key. */
@Document("auth_identities")
@CompoundIndexes({
        @CompoundIndex(name = "uk_provider_subject", def = "{'provider': 1, 'providerSubject': 1}", unique = true),
        @CompoundIndex(name = "uk_user_provider", def = "{'userId': 1, 'provider': 1}", unique = true)
})
public class AuthIdentity {

    @Id
    private UUID id = UUID.randomUUID();

    private UUID userId;

    private AuthProvider provider;

    private String providerSubject;

    private String providerEmail;

    private Instant createdAt = Instant.now();

    private Instant lastLoginAt;

    protected AuthIdentity() {
    }

    public AuthIdentity(UUID userId, AuthProvider provider, String providerSubject, String providerEmail) {
        this.userId = userId;
        this.provider = provider;
        this.providerSubject = providerSubject;
        this.providerEmail = providerEmail;
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public AuthProvider getProvider() { return provider; }
    public String getProviderSubject() { return providerSubject; }
    public String getProviderEmail() { return providerEmail; }
    public void setProviderEmail(String providerEmail) { this.providerEmail = providerEmail; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }
}
