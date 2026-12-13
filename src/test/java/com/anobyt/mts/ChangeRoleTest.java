package com.anobyt.mts;

import com.anobyt.mts.entity.Role;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.repository.UserRepository;
import com.anobyt.mts.security.AccessTokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ChangeRoleTest {

    @DynamicPropertySource
    static void mongo(DynamicPropertyRegistry registry) {
        EmbeddedMongo.register(registry);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserRepository users;
    @Autowired
    AccessTokenService tokens;

    @Test
    void onlyTheSuperAdminChangesRoles() throws Exception {
        User owner = user(Role.SUPER_ADMIN);
        User admin = user(Role.ADMIN);
        User student = user(Role.USER);

        change(student, student, "ADMIN").andExpect(status().isForbidden());
        change(admin, student, "ADMIN").andExpect(status().isForbidden());
        assertEquals(Role.USER, role(student));

        change(owner, student, "ADMIN").andExpect(status().isOk()).andExpect(jsonPath("$.roles[0]").value("ADMIN"));
        assertEquals(Role.ADMIN, role(student));
        change(owner, student, "USER").andExpect(status().isOk());
        assertEquals(Role.USER, role(student));

        change(owner, student, "SUPER_ADMIN").andExpect(status().isForbidden());
        change(owner, owner, "USER").andExpect(status().isForbidden());
        change(owner, student, "KING").andExpect(status().isBadRequest());
        mvc.perform(put("/api/v1/admin/users/" + UUID.randomUUID() + "/role").contentType(MediaType.APPLICATION_JSON)
                .content("{\"role\":\"ADMIN\"}").header("Authorization", "Bearer " + tokens.create(owner).value()))
                .andExpect(status().isNotFound());
        mvc.perform(put("/api/v1/admin/users/" + student.getId() + "/role").contentType(MediaType.APPLICATION_JSON)
                .content("{\"role\":\"ADMIN\"}")).andExpect(status().isUnauthorized());
    }

    private User user(Role role) {
        User user = new User();
        user.setName(role.name());
        user.setEmail(UUID.randomUUID() + "@example.com");
        user.setEmailVerified(true);
        user.setRole(role);
        return users.save(user);
    }

    private Role role(User user) {
        return users.findById(user.getId()).orElseThrow().getRole();
    }

    private ResultActions change(User actor, User target, String role) throws Exception {
        return mvc.perform(put("/api/v1/admin/users/" + target.getId() + "/role").contentType(MediaType.APPLICATION_JSON)
                .content("{\"role\":\"" + role + "\"}").header("Authorization", "Bearer " + tokens.create(actor).value()));
    }
}
