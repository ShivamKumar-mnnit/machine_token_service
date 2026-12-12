package com.anobyt.mts.oauth;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.dto.AuthResponse;
import com.anobyt.mts.entity.*;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.exception.OAuthFlowException;
import com.anobyt.mts.repository.OAuthStateRepository;
import com.anobyt.mts.repository.UserRepository;
import com.anobyt.mts.service.OneTimeTokenService;
import com.anobyt.mts.service.RefreshTokenService;
import com.anobyt.mts.util.ClientInfo;
import com.anobyt.mts.util.SecureTokens;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Orchestrates Google/GitHub sign-in and account linking.
 *
 * <ol>
 *   <li>{@link #startAuthorization} stores a one-time state (+ PKCE verifier and nonce) and returns the provider URL.</li>
 *   <li>{@link #handleCallback} validates the state, exchanges the code, resolves the user and returns a
 *       frontend URL carrying a short-lived one-time {@code code} (never the tokens themselves).</li>
 *   <li>{@link #exchangeLoginCode} swaps that code for access/refresh tokens.</li>
 * </ol>
 */
@Service
public class OAuthService {

    private static final Logger log = LoggerFactory.getLogger(OAuthService.class);

    private final Map<AuthProvider, OAuthProviderClient> clients = new EnumMap<>(AuthProvider.class);
    private final OAuthStateRepository stateRepository;
    private final OAuthAccountService accountService;
    private final OneTimeTokenService oneTimeTokenService;
    private final RefreshTokenService refreshTokenService;
    private final UserRepository userRepository;
    private final AppProperties.OAuth config;
    private final MongoTemplate mongo;

    public OAuthService(List<OAuthProviderClient> providerClients, OAuthStateRepository stateRepository,
                        OAuthAccountService accountService, OneTimeTokenService oneTimeTokenService,
                        RefreshTokenService refreshTokenService, UserRepository userRepository, AppProperties props,
                        MongoTemplate mongo) {
        this.mongo = mongo;
        providerClients.forEach(c -> clients.put(c.provider(), c));
        this.stateRepository = stateRepository;
        this.accountService = accountService;
        this.oneTimeTokenService = oneTimeTokenService;
        this.refreshTokenService = refreshTokenService;
        this.userRepository = userRepository;
        this.config = props.oauth();
    }

    /** @param linkUserId the authenticated user for LINK mode, null for LOGIN */
    public String startAuthorization(String providerPath, OAuthFlowMode mode, UUID linkUserId) {
        OAuthProviderClient client = configuredClient(providerPath);
        String state = SecureTokens.randomToken();
        String nonce = SecureTokens.randomToken();
        String codeVerifier = SecureTokens.randomToken();
        stateRepository.save(new OAuthState(SecureTokens.sha256Hex(state), client.provider(), mode, linkUserId,
                nonce, codeVerifier, Instant.now().plus(config.stateTtl())));
        return client.authorizationUrl(state, nonce, SecureTokens.pkceChallenge(codeVerifier));
    }

    /** Handles the provider redirect and returns where to send the browser next. Never throws. */
    public String handleCallback(String providerPath, String code, String state, String providerError) {
        try {
            AuthProvider provider = AuthProvider.fromPath(providerPath)
                    .orElseThrow(() -> new OAuthFlowException("invalid_provider", "Unknown provider"));
            OAuthState saved = consumeState(provider, state);
            if (providerError != null) {
                throw new OAuthFlowException("access_denied", "Provider returned error: " + providerError);
            }
            if (code == null || code.isBlank()) {
                throw new OAuthFlowException("invalid_request", "Missing authorization code");
            }
            OAuthProviderClient client = clients.get(provider);
            ProviderUser providerUser = client.fetchUser(code, saved.getCodeVerifier(), saved.getNonce());
            if (!providerUser.emailVerified()) {
                throw new OAuthFlowException("email_not_verified", "Your " + provider.pathName() + " email is not verified");
            }

            if (saved.getMode() == OAuthFlowMode.LINK) {
                accountService.link(saved.getUserId(), provider, providerUser);
                return frontendUrl(Map.of("status", "linked", "provider", provider.pathName()));
            }
            User user = accountService.loginOrRegister(provider, providerUser);
            String loginCode = oneTimeTokenService.create(user.getId(), OneTimeTokenPurpose.OAUTH_LOGIN, config.loginCodeTtl());
            return frontendUrl(Map.of("code", loginCode, "provider", provider.pathName()));
        } catch (OAuthFlowException e) {
            log.info("OAuth callback failed for {}: {} ({})", providerPath, e.getCode(), e.getMessage());
            return frontendUrl(Map.of("error", e.getCode()));
        } catch (RuntimeException e) {
            log.error("Unexpected OAuth callback failure for {}", providerPath, e);
            return frontendUrl(Map.of("error", "server_error"));
        }
    }

    /** Swaps the one-time code from the callback redirect for tokens. */
    public AuthResponse exchangeLoginCode(String code, ClientInfo client) {
        User user = oneTimeTokenService.consume(code, OneTimeTokenPurpose.OAUTH_LOGIN)
                .flatMap(userRepository::findById)
                .orElseThrow(() -> ApiException.unauthorized("INVALID_LOGIN_CODE", "Login code is invalid or has expired"));
        return refreshTokenService.issueTokens(user, client);
    }

    private OAuthState consumeState(AuthProvider provider, String state) {
        if (state == null || state.isBlank()) {
            throw new OAuthFlowException("invalid_state", "Missing state");
        }
        // Atomic find-and-delete: a state can be used exactly once.
        OAuthState saved = mongo.findAndRemove(
                new Query(Criteria.where("stateHash").is(SecureTokens.sha256Hex(state))), OAuthState.class);
        if (saved == null) {
            throw new OAuthFlowException("invalid_state", "Unknown or already used state");
        }
        if (saved.getProvider() != provider || saved.getExpiresAt().isBefore(Instant.now())) {
            throw new OAuthFlowException("invalid_state", "State expired or issued for another provider");
        }
        return saved;
    }

    private OAuthProviderClient configuredClient(String providerPath) {
        AuthProvider provider = AuthProvider.fromPath(providerPath)
                .orElseThrow(() -> ApiException.notFound("UNKNOWN_PROVIDER", "Unknown provider: " + providerPath));
        OAuthProviderClient client = clients.get(provider);
        if (client == null || !client.isConfigured()) {
            throw ApiException.serviceUnavailable("PROVIDER_NOT_CONFIGURED", provider.pathName() + " sign-in is not configured");
        }
        return client;
    }

    private String frontendUrl(Map<String, String> params) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(config.frontendRedirectUrl());
        params.forEach(builder::queryParam);
        return builder.encode().build().toUriString();
    }
}
