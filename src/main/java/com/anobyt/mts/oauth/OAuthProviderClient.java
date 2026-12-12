package com.anobyt.mts.oauth;

import com.anobyt.mts.entity.AuthProvider;

public interface OAuthProviderClient {

    AuthProvider provider();

    boolean isConfigured();

    /** URL to send the browser to. */
    String authorizationUrl(String state, String nonce, String codeChallenge);

    /** Exchanges the authorization code and returns the validated provider identity. */
    ProviderUser fetchUser(String code, String codeVerifier, String expectedNonce);
}
