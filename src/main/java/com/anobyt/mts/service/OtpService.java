package com.anobyt.mts.service;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.entity.OtpCode;
import com.anobyt.mts.entity.OtpPurpose;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.repository.OtpCodeRepository;
import com.anobyt.mts.util.SecureTokens;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.FindAndModifyOptions;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Six-digit, single-use, purpose-bound email OTPs. Codes are stored as an HMAC (keyed with
 * {@code app.otp.secret}) so a database leak does not reveal usable codes. Expired codes are removed
 * by a MongoDB TTL index.
 */
@Service
public class OtpService {

    private static final int CODE_DIGITS = 6;

    private final OtpCodeRepository repository;
    private final MongoTemplate mongo;
    private final AppProperties.Otp config;
    private final SecretKeySpec hmacKey;

    public OtpService(OtpCodeRepository repository, MongoTemplate mongo, AppProperties props) {
        this.repository = repository;
        this.mongo = mongo;
        this.config = props.otp();
        if (config.secret() == null || config.secret().length() < 16) {
            throw new IllegalStateException("OTP_SECRET must be set and at least 16 characters long");
        }
        this.hmacKey = new SecretKeySpec(config.secret().getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    public Duration ttl() {
        return config.ttl();
    }

    /** Issues a new code, or throws 429 if one was issued too recently. */
    public String issue(String email, OtpPurpose purpose) {
        return tryIssue(email, purpose).orElseThrow(() -> ApiException.tooManyRequests("OTP_COOLDOWN",
                "Please wait " + config.resendCooldown().toSeconds() + " seconds before requesting another code"));
    }

    /**
     * Issues a new code (invalidating any previous active code), or returns empty if the resend
     * cooldown has not elapsed. Used by flows that must not reveal whether an account exists.
     */
    public Optional<String> tryIssue(String email, OtpPurpose purpose) {
        Instant now = Instant.now();
        Optional<OtpCode> last = repository.findFirstByEmailAndPurposeOrderByCreatedAtDesc(email, purpose);
        if (last.isPresent() && last.get().getCreatedAt().plus(config.resendCooldown()).isAfter(now)) {
            return Optional.empty();
        }
        mongo.updateMulti(activeFor(email, purpose), new Update().set("consumedAt", now), OtpCode.class);
        String code = SecureTokens.numericCode(CODE_DIGITS);
        repository.save(new OtpCode(email, purpose, hash(email, purpose, code), now.plus(config.ttl())));
        return Optional.of(code);
    }

    /** Validates and consumes a code. Each attempt is counted atomically. */
    public void verify(String email, OtpPurpose purpose, String code) {
        Instant now = Instant.now();
        // Atomically count this attempt against the newest active code.
        Query query = activeFor(email, purpose).with(Sort.by(Sort.Direction.DESC, "createdAt")).limit(1);
        OtpCode otp = mongo.findAndModify(query, new Update().inc("attempts", 1),
                FindAndModifyOptions.options().returnNew(true), OtpCode.class);
        if (otp == null) {
            throw invalid();
        }
        if (otp.getExpiresAt().isBefore(now)) {
            consume(otp);
            throw ApiException.badRequest("OTP_EXPIRED", "The code has expired. Please request a new one");
        }
        if (otp.getAttempts() > config.maxAttempts()) {
            consume(otp);
            throw attemptsExceeded();
        }
        boolean matches = MessageDigest.isEqual(
                otp.getCodeHash().getBytes(StandardCharsets.US_ASCII),
                hash(email, purpose, code).getBytes(StandardCharsets.US_ASCII));
        if (!matches) {
            if (otp.getAttempts() >= config.maxAttempts()) {
                consume(otp);
                throw attemptsExceeded();
            }
            throw invalid();
        }
        // Single use: only one concurrent request can consume the code.
        if (!consume(otp)) {
            throw invalid();
        }
    }

    private boolean consume(OtpCode otp) {
        Query query = new Query(Criteria.where("_id").is(otp.getId()).and("consumedAt").is(null));
        return mongo.updateFirst(query, new Update().set("consumedAt", Instant.now()), OtpCode.class).getModifiedCount() == 1;
    }

    private static Query activeFor(String email, OtpPurpose purpose) {
        return new Query(Criteria.where("email").is(email).and("purpose").is(purpose).and("consumedAt").is(null));
    }

    private String hash(String email, OtpPurpose purpose, String code) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(hmacKey);
            byte[] digest = mac.doFinal((purpose.name() + "|" + email + "|" + code).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC failure", e);
        }
    }

    private static ApiException invalid() {
        return ApiException.badRequest("INVALID_OTP", "The code is invalid or has expired");
    }

    private static ApiException attemptsExceeded() {
        return ApiException.badRequest("OTP_ATTEMPTS_EXCEEDED", "Too many incorrect attempts. Please request a new code");
    }
}
