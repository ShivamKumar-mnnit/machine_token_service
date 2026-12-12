package com.anobyt.mts.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;

/**
 * Reads the access token from the Authorization header. Accepts both {@code Authorization: <token>}
 * and {@code Authorization: Bearer <token>}. Public endpoints ignore the header so that a stale token
 * sent by a client never blocks login/refresh calls.
 */
public class AuthorizationHeaderTokenResolver implements BearerTokenResolver {

    private static final String BEARER_PREFIX = "bearer ";

    @Override
    public String resolve(HttpServletRequest request) {
        if (PublicEndpoints.MATCHER.matches(request)) {
            return null;
        }
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || header.isBlank()) {
            return null;
        }
        String value = header.strip();
        if (value.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            value = value.substring(BEARER_PREFIX.length()).strip();
        }
        // An empty value still counts as an (invalid) token attempt -> 401 instead of anonymous.
        return value.isEmpty() ? "invalid" : value;
    }
}
