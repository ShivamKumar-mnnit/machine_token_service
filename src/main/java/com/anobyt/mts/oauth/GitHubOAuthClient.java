package com.anobyt.mts.oauth;

import com.anobyt.mts.config.AppProperties;
import com.anobyt.mts.entity.AuthProvider;
import com.anobyt.mts.exception.OAuthFlowException;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * GitHub OAuth (authorization code + PKCE). The numeric GitHub user id is the stable identity; the
 * email comes from GET /user/emails and must be marked verified by GitHub.
 */
@Component
public class GitHubOAuthClient implements OAuthProviderClient {

    static final String AUTHORIZATION_ENDPOINT = "https://github.com/login/oauth/authorize";
    static final String TOKEN_ENDPOINT = "https://github.com/login/oauth/access_token";
    static final String USER_ENDPOINT = "https://api.github.com/user";
    static final String EMAILS_ENDPOINT = "https://api.github.com/user/emails";

    private final AppProperties.Provider config;
    private final RestClient restClient;

    public GitHubOAuthClient(AppProperties props, RestClient oauthRestClient) {
        this.config = props.oauth().github();
        this.restClient = oauthRestClient;
    }

    @Override
    public AuthProvider provider() {
        return AuthProvider.GITHUB;
    }

    @Override
    public boolean isConfigured() {
        return config != null && config.isConfigured();
    }

    @Override
    public String authorizationUrl(String state, String nonce, String codeChallenge) {
        return UriComponentsBuilder.fromUriString(AUTHORIZATION_ENDPOINT)
                .queryParam("client_id", config.clientId())
                .queryParam("redirect_uri", config.redirectUri())
                .queryParam("scope", "read:user user:email")
                .queryParam("state", state)
                .queryParam("code_challenge", codeChallenge)
                .queryParam("code_challenge_method", "S256")
                .queryParam("allow_signup", "true")
                .encode()
                .build()
                .toUriString();
    }

    @Override
    public ProviderUser fetchUser(String code, String codeVerifier, String expectedNonce) {
        String accessToken = exchangeCode(code, codeVerifier);
        try {
            Map<String, Object> user = restClient.get().uri(USER_ENDPOINT)
                    .headers(h -> githubHeaders(h, accessToken))
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {
                    });
            List<GitHubEmail> emails = restClient.get().uri(EMAILS_ENDPOINT)
                    .headers(h -> githubHeaders(h, accessToken))
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {
                    });

            Object id = user == null ? null : user.get("id");
            if (id == null) {
                throw new OAuthFlowException("provider_error", "GitHub did not return a user id");
            }
            GitHubEmail email = (emails == null ? List.<GitHubEmail>of() : emails).stream()
                    .filter(GitHubEmail::verified)
                    .min(Comparator.comparing((GitHubEmail e) -> !e.primary()))
                    .orElseThrow(() -> new OAuthFlowException("email_not_verified",
                            "Your GitHub account has no verified email address"));
            String name = user.get("name") instanceof String n && !n.isBlank() ? n : (String) user.get("login");
            return new ProviderUser(String.valueOf(id), email.email(), true, name);
        } catch (RestClientException e) {
            throw new OAuthFlowException("provider_error", "GitHub API call failed", e);
        }
    }

    private String exchangeCode(String code, String codeVerifier) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("client_id", config.clientId());
        form.add("client_secret", config.clientSecret());
        form.add("code", code);
        form.add("redirect_uri", config.redirectUri());
        form.add("code_verifier", codeVerifier);
        Map<String, Object> response;
        try {
            response = restClient.post().uri(TOKEN_ENDPOINT)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .accept(MediaType.APPLICATION_JSON)
                    .body(form)
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {
                    });
        } catch (RestClientException e) {
            throw new OAuthFlowException("provider_error", "GitHub token exchange failed", e);
        }
        // GitHub returns 200 with an "error" field on failure.
        if (response == null || !(response.get("access_token") instanceof String token)) {
            String error = response == null ? "no response" : String.valueOf(response.get("error"));
            throw new OAuthFlowException("provider_error", "GitHub token exchange failed: " + error);
        }
        return token;
    }

    private static void githubHeaders(org.springframework.http.HttpHeaders headers, String accessToken) {
        headers.setBearerAuth(accessToken);
        headers.set("Accept", "application/vnd.github+json");
        headers.set("X-GitHub-Api-Version", "2022-11-28");
    }

    record GitHubEmail(String email, boolean primary, boolean verified) {
    }
}
