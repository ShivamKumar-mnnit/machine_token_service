package com.anobyt.mts.oauth;

/**
 * Identity returned by an OAuth provider after a successful code exchange.
 *
 * @param subject       stable provider user id (Google "sub", GitHub numeric id) - the linking key
 * @param email         email reported by the provider
 * @param emailVerified whether the provider asserts the email is verified
 * @param name          display name, may be null
 */
public record ProviderUser(String subject, String email, boolean emailVerified, String name) {
}
