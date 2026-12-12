package com.anobyt.mts.mapper;

import com.anobyt.mts.dto.UserProfileResponse;
import com.anobyt.mts.dto.UserSummary;
import com.anobyt.mts.entity.AuthIdentity;
import com.anobyt.mts.entity.User;
import org.springframework.stereotype.Component;

import java.util.Comparator;
import java.util.List;

@Component
public class UserMapper {

    public UserSummary toSummary(User user) {
        return new UserSummary(user.getId(), user.getName(), user.getEmail(), user.isEmailVerified(), roles(user));
    }

    public UserProfileResponse toProfile(User user, List<AuthIdentity> identities) {
        List<UserProfileResponse.LinkedIdentity> linked = identities.stream()
                .sorted(Comparator.comparing(AuthIdentity::getCreatedAt))
                .map(i -> new UserProfileResponse.LinkedIdentity(i.getProvider().pathName(), i.getProviderEmail(), i.getCreatedAt()))
                .toList();
        return new UserProfileResponse(user.getId(), user.getName(), user.getEmail(), user.isEmailVerified(),
                user.hasPassword(), user.getStatus().name(), roles(user), linked, user.getCreatedAt());
    }

    public List<String> roles(User user) {
        return List.of(user.getRole().name());
    }
}
