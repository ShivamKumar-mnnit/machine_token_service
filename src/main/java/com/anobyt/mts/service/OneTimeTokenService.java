package com.anobyt.mts.service;

import com.anobyt.mts.entity.OneTimeToken;
import com.anobyt.mts.entity.OneTimeTokenPurpose;
import com.anobyt.mts.repository.OneTimeTokenRepository;
import com.anobyt.mts.util.SecureTokens;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** Short-lived, single-use opaque tokens bound to a user and a purpose. */
@Service
public class OneTimeTokenService {

    private final OneTimeTokenRepository repository;
    private final MongoTemplate mongo;

    public OneTimeTokenService(OneTimeTokenRepository repository, MongoTemplate mongo) {
        this.repository = repository;
        this.mongo = mongo;
    }

    public String create(UUID userId, OneTimeTokenPurpose purpose, Duration ttl) {
        String raw = SecureTokens.randomToken();
        repository.save(new OneTimeToken(userId, purpose, SecureTokens.sha256Hex(raw), Instant.now().plus(ttl)));
        return raw;
    }

    /** Atomically consumes the token and returns its user id, or empty if unknown, expired or already used. */
    public Optional<UUID> consume(String raw, OneTimeTokenPurpose purpose) {
        Instant now = Instant.now();
        Query query = new Query(Criteria.where("tokenHash").is(SecureTokens.sha256Hex(raw))
                .and("purpose").is(purpose)
                .and("consumedAt").is(null)
                .and("expiresAt").gt(now));
        OneTimeToken token = mongo.findAndModify(query, new Update().set("consumedAt", now), OneTimeToken.class);
        return Optional.ofNullable(token).map(OneTimeToken::getUserId);
    }
}
