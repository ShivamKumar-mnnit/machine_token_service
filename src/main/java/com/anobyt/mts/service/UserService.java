package com.anobyt.mts.service;

import com.anobyt.mts.dto.UserProfileResponse;
import com.anobyt.mts.entity.Role;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.mapper.UserMapper;
import com.anobyt.mts.repository.AuthIdentityRepository;
import com.anobyt.mts.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    private final UserRepository userRepository;
    private final AuthIdentityRepository identityRepository;
    private final UserMapper userMapper;

    public UserService(UserRepository userRepository, AuthIdentityRepository identityRepository, UserMapper userMapper) {
        this.userRepository = userRepository;
        this.identityRepository = identityRepository;
        this.userMapper = userMapper;
    }

    public UserProfileResponse getProfile(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> ApiException.notFound("USER_NOT_FOUND", "User not found"));
        return userMapper.toProfile(user, identityRepository.findByUserId(userId));
    }

    /**
     * Makes a user an ADMIN or a USER again. Only for the super admin. The role is checked in the database, not in the
     * token, so a removed super admin loses this right at once. The user gets the new role with the next token refresh.
     */
    public UserProfileResponse changeRole(UUID actorId, UUID userId, Role role) {
        boolean superAdmin = userRepository.findById(actorId)
                .filter(actor -> actor.getRole() == Role.SUPER_ADMIN).isPresent();
        if (!superAdmin) {
            throw ApiException.forbidden("FORBIDDEN", "Only the super admin can change roles");
        }
        if (role == Role.SUPER_ADMIN) {
            throw ApiException.forbidden("ROLE_NOT_ASSIGNABLE", "SUPER_ADMIN can only be set in the database");
        }
        User user = userRepository.findById(userId)
                .orElseThrow(() -> ApiException.notFound("USER_NOT_FOUND", "User not found"));
        if (user.getRole() == Role.SUPER_ADMIN) {
            throw ApiException.forbidden("SUPER_ADMIN_PROTECTED", "The role of a super admin cannot be changed here");
        }
        if (user.getRole() != role) {
            log.info("Super admin {} changed the role of user {} from {} to {}", actorId, userId, user.getRole(), role);
            user.setRole(role);
            userRepository.save(user);
        }
        return getProfile(userId);
    }
}
