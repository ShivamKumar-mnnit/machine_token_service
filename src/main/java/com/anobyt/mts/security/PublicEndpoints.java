package com.anobyt.mts.security;

import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.Arrays;

/** Endpoints that never require an access token. */
public final class PublicEndpoints {

    private static final String[] PATHS = {
            "/api/v1/auth/signup",
            "/api/v1/auth/signup/**",
            "/api/v1/auth/login/**",
            "/api/v1/auth/token/refresh",
            "/api/v1/auth/logout",
            "/api/v1/auth/password/**",
            "/api/v1/auth/oauth2/*/authorize",
            "/api/v1/auth/oauth2/*/callback",
            "/api/v1/auth/oauth2/exchange",
            "/.well-known/jwks.json",
            "/actuator/health",
            "/actuator/health/**",
            "/error"
    };

    public static final RequestMatcher MATCHER = new OrRequestMatcher(Arrays.stream(PATHS)
            .map(p -> (RequestMatcher) PathPatternRequestMatcher.withDefaults().matcher(p))
            .toList());

    private PublicEndpoints() {
    }
}
