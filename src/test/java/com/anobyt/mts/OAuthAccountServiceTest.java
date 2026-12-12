package com.anobyt.mts;

import com.anobyt.mts.entity.AuthProvider;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.OAuthFlowException;
import com.anobyt.mts.oauth.OAuthAccountService;
import com.anobyt.mts.oauth.ProviderUser;
import com.anobyt.mts.repository.AuthIdentityRepository;
import com.anobyt.mts.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@ActiveProfiles("test")
class OAuthAccountServiceTest {

    @DynamicPropertySource
    static void mongo(DynamicPropertyRegistry registry) {
        EmbeddedMongo.register(registry);
    }

    @Autowired
    OAuthAccountService service;
    @Autowired
    UserRepository userRepository;
    @Autowired
    AuthIdentityRepository identityRepository;

    @Test
    void newProviderUserIsCreatedAndSecondLoginReturnsSameUser() {
        String email = "g-" + UUID.randomUUID() + "@example.com";
        ProviderUser pu = new ProviderUser("google-sub-" + UUID.randomUUID(), email, true, "Google User");

        User first = service.loginOrRegister(AuthProvider.GOOGLE, pu);
        User second = service.loginOrRegister(AuthProvider.GOOGLE, pu);

        assertThat(second.getId()).isEqualTo(first.getId());
        assertThat(first.isEmailVerified()).isTrue();
        assertThat(first.hasPassword()).isFalse();
        assertThat(identityRepository.findByUserId(first.getId())).hasSize(1);
    }

    @Test
    void matchingEmailIsNotAutoLinked() {
        String email = "gh-" + UUID.randomUUID() + "@example.com";
        service.loginOrRegister(AuthProvider.GOOGLE, new ProviderUser("g-" + UUID.randomUUID(), email, true, "X"));

        ProviderUser github = new ProviderUser("gh-" + UUID.randomUUID(), email, true, "X");
        assertThatThrownBy(() -> service.loginOrRegister(AuthProvider.GITHUB, github))
                .isInstanceOf(OAuthFlowException.class)
                .extracting("code").isEqualTo("account_exists_link_required");
    }

    @Test
    void explicitLinkAttachesIdentityAndPreventsLinkingToTwoUsers() {
        User a = service.loginOrRegister(AuthProvider.GOOGLE,
                new ProviderUser("g-" + UUID.randomUUID(), "a-" + UUID.randomUUID() + "@example.com", true, "A"));
        User b = service.loginOrRegister(AuthProvider.GOOGLE,
                new ProviderUser("g-" + UUID.randomUUID(), "b-" + UUID.randomUUID() + "@example.com", true, "B"));

        ProviderUser github = new ProviderUser("gh-" + UUID.randomUUID(), "other@example.com", true, "A on GitHub");
        service.link(a.getId(), AuthProvider.GITHUB, github);
        assertThat(service.loginOrRegister(AuthProvider.GITHUB, github).getId()).isEqualTo(a.getId());

        assertThatThrownBy(() -> service.link(b.getId(), AuthProvider.GITHUB, github))
                .isInstanceOf(OAuthFlowException.class)
                .extracting("code").isEqualTo("identity_already_linked");
    }
}
