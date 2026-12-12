package com.anobyt.mts.service;

import com.anobyt.mts.dto.UserProfileResponse;
import com.anobyt.mts.entity.User;
import com.anobyt.mts.exception.ApiException;
import com.anobyt.mts.mapper.UserMapper;
import com.anobyt.mts.repository.AuthIdentityRepository;
import com.anobyt.mts.repository.UserRepository;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
public class UserService {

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
}
