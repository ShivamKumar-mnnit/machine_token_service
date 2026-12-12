package com.anobyt.mts.oauth;

import com.anobyt.mts.entity.AuthIdentity;
import com.anobyt.mts.entity.AuthProvider;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.OAuthFlowException;
import com.anobyt.mts.repository.AuthIdentityRepository;
import com.anobyt.mts.repository.UserRepository;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.UUID;

import static com.anobyt.mts.util.EmailNormalizer.normalize;

/**
 * Maps provider identities to users. Identities are matched ONLY by (provider, provider subject).
 * A matching email never links accounts automatically - that requires the explicit, authenticated
 * linking flow ({@link #link}).
 */
@Service
public class OAuthAccountService {

    private final UserRepository userRepository;
    private final AuthIdentityRepository identityRepository;

    public OAuthAccountService(UserRepository userRepository, AuthIdentityRepository identityRepository) {
        this.userRepository = userRepository;
        this.identityRepository = identityRepository;
    }

    public User loginOrRegister(AuthProvider provider, ProviderUser providerUser) {
        String email = normalize(providerUser.email());
        var existingIdentity = identityRepository.findByProviderAndProviderSubject(provider, providerUser.subject());
        if (existingIdentity.isPresent()) {
            AuthIdentity identity = existingIdentity.get();
            User user = userRepository.findById(identity.getUserId())
                    .filter(User::isActive)
                    .orElseThrow(() -> new OAuthFlowException("account_disabled", "This account is disabled"));
            identity.setLastLoginAt(Instant.now());
            identity.setProviderEmail(email);
            identityRepository.save(identity);
            return user;
        }

        if (email == null || email.isBlank()) {
            throw new OAuthFlowException("email_not_verified", "The provider did not return a verified email");
        }
        if (userRepository.existsByEmail(email)) {
            // Same email, different sign-in method: do NOT auto-link. The user must sign in with their
            // existing method and link this provider explicitly.
            throw new OAuthFlowException("account_exists_link_required",
                    "An account with this email already exists. Sign in and link " + provider.pathName() + " from your account");
        }

        User user = new User();
        user.setEmail(email);
        user.setName(displayName(providerUser, email));
        user.setEmailVerified(true);
        try {
            userRepository.insert(user);
        } catch (DuplicateKeyException e) {
            throw new OAuthFlowException("account_exists_link_required", "An account with this email already exists");
        }

        AuthIdentity identity = new AuthIdentity(user.getId(), provider, providerUser.subject(), email);
        identity.setLastLoginAt(Instant.now());
        try {
            identityRepository.insert(identity);
        } catch (DuplicateKeyException e) {
            // A concurrent sign-in with the same provider account won the race; drop our duplicate user.
            userRepository.delete(user);
            return identityRepository.findByProviderAndProviderSubject(provider, providerUser.subject())
                    .flatMap(i -> userRepository.findById(i.getUserId()))
                    .orElseThrow(() -> new OAuthFlowException("server_error", "Could not create account"));
        }
        return user;
    }

    /** Links a provider identity to an already-authenticated user (explicit linking flow). */
    public void link(UUID userId, AuthProvider provider, ProviderUser providerUser) {
        User user = userRepository.findById(userId)
                .filter(User::isActive)
                .orElseThrow(() -> new OAuthFlowException("account_disabled", "Account not found or disabled"));

        var existing = identityRepository.findByProviderAndProviderSubject(provider, providerUser.subject());
        if (existing.isPresent()) {
            if (existing.get().getUserId().equals(userId)) {
                return; // already linked to this user
            }
            throw new OAuthFlowException("identity_already_linked",
                    "This " + provider.pathName() + " account is already linked to a different user");
        }
        if (identityRepository.existsByUserIdAndProvider(userId, provider)) {
            throw new OAuthFlowException("provider_already_linked",
                    "A different " + provider.pathName() + " account is already linked to your account");
        }
        try {
            identityRepository.insert(new AuthIdentity(user.getId(), provider, providerUser.subject(), normalize(providerUser.email())));
        } catch (DuplicateKeyException e) {
            throw new OAuthFlowException("identity_already_linked",
                    "This " + provider.pathName() + " account is already linked");
        }
    }

    private static String displayName(ProviderUser providerUser, String email) {
        String name = providerUser.name();
        if (name == null || name.isBlank()) {
            name = email.substring(0, email.indexOf('@'));
        }
        name = name.strip();
        return name.length() > 100 ? name.substring(0, 100) : name;
    }
}
