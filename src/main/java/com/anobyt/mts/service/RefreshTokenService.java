package com.anobyt.mts.service;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.dto.AuthResponse;
import com.anobyt.mts.entity.RefreshToken;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.mapper.UserMapper;
import com.anobyt.mts.repository.RefreshTokenRepository;
import com.anobyt.mts.repository.UserRepository;
import com.anobyt.mts.security.AccessTokenService;
import com.anobyt.mts.util.ClientInfo;
import com.anobyt.mts.util.SecureTokens;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/** Issues access + refresh token pairs and manages refresh-token sessions (rotation, reuse detection, revocation). */
@Service
public class RefreshTokenService {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);

    private final RefreshTokenRepository repository;
    private final UserRepository userRepository;
    private final MongoTemplate mongo;
    private final AccessTokenService accessTokenService;
    private final UserMapper userMapper;
    private final Duration refreshTtl;

    public RefreshTokenService(RefreshTokenRepository repository, UserRepository userRepository, MongoTemplate mongo,
                               AccessTokenService accessTokenService, UserMapper userMapper, AppProperties props) {
        this.repository = repository;
        this.userRepository = userRepository;
        this.mongo = mongo;
        this.accessTokenService = accessTokenService;
        this.userMapper = userMapper;
        this.refreshTtl = props.jwt().refreshTokenTtl();
    }

    /** Starts a new session (new token family) for a freshly authenticated user. */
    public AuthResponse issueTokens(User user, ClientInfo client) {
        if (!user.isActive()) {
            throw ApiException.forbidden("ACCOUNT_DISABLED", "This account is disabled");
        }
        String raw = SecureTokens.randomToken();
        repository.save(new RefreshToken(user.getId(), SecureTokens.sha256Hex(raw), UUID.randomUUID(),
                Instant.now().plus(refreshTtl), client.userAgent(), client.ipAddress()));
        return buildResponse(user, raw);
    }

    /**
     * Rotates a refresh token. Presenting a token that was already rotated indicates theft, so the
     * whole token family (session) is revoked.
     */
    public AuthResponse refresh(String rawToken, ClientInfo client) {
        RefreshToken current = repository.findByTokenHash(SecureTokens.sha256Hex(rawToken))
                .orElseThrow(RefreshTokenService::invalidRefreshToken);
        Instant now = Instant.now();
        if (current.getRevokedAt() != null) {
            if (current.getReplacedById() != null) {
                reuseDetected(current, now);
            }
            throw invalidRefreshToken();
        }
        if (current.getExpiresAt().isBefore(now)) {
            throw invalidRefreshToken();
        }
        User user = userRepository.findById(current.getUserId()).orElse(null);
        if (user == null || !user.isActive()) {
            revokeAllForUser(current.getUserId());
            throw invalidRefreshToken();
        }

        // Atomically claim the current token; only one concurrent request can win.
        UUID nextId = UUID.randomUUID();
        Query claim = new Query(Criteria.where("_id").is(current.getId()).and("revokedAt").is(null));
        long claimed = mongo.updateFirst(claim, new Update().set("revokedAt", now).set("replacedById", nextId),
                RefreshToken.class).getModifiedCount();
        if (claimed != 1) {
            reuseDetected(current, now);
            throw invalidRefreshToken();
        }

        String raw = SecureTokens.randomToken();
        RefreshToken next = new RefreshToken(nextId, user.getId(), SecureTokens.sha256Hex(raw), current.getFamilyId(),
                now.plus(refreshTtl), client.userAgent(), client.ipAddress());
        mongo.insert(next);
        return buildResponse(user, raw);
    }

    /** Logout: revokes the session the refresh token belongs to. Unknown tokens are ignored. */
    public void revoke(String rawToken) {
        repository.findByTokenHash(SecureTokens.sha256Hex(rawToken))
                .ifPresent(token -> revokeFamily(token.getFamilyId(), Instant.now()));
    }

    public long revokeAllForUser(UUID userId) {
        Query query = new Query(Criteria.where("userId").is(userId).and("revokedAt").is(null));
        return mongo.updateMulti(query, new Update().set("revokedAt", Instant.now()), RefreshToken.class).getModifiedCount();
    }

    private void revokeFamily(UUID familyId, Instant now) {
        Query query = new Query(Criteria.where("familyId").is(familyId).and("revokedAt").is(null));
        mongo.updateMulti(query, new Update().set("revokedAt", now), RefreshToken.class);
    }

    private void reuseDetected(RefreshToken token, Instant now) {
        log.warn("Refresh token reuse detected for user {} (family {}); revoking session",
                token.getUserId(), token.getFamilyId());
        revokeFamily(token.getFamilyId(), now);
    }

    private AuthResponse buildResponse(User user, String rawRefreshToken) {
        AccessTokenService.IssuedAccessToken access = accessTokenService.create(user);
        long expiresIn = Duration.between(Instant.now(), access.expiresAt()).toSeconds();
        return new AuthResponse(access.value(), "Bearer", expiresIn, rawRefreshToken, refreshTtl.toSeconds(),
                userMapper.toSummary(user));
    }

    private static ApiException invalidRefreshToken() {
        return ApiException.unauthorized("INVALID_REFRESH_TOKEN", "Refresh token is invalid, expired or revoked");
    }
}
