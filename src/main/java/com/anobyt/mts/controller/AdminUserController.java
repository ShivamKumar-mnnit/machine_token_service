package com.anobyt.mts.controller;

import com.anobyt.mts.dto.ChangeRoleRequest;
import com.anobyt.mts.dto.UserProfileResponse;
import com.anobyt.mts.security.CurrentUser;
import com.anobyt.mts.service.UserService;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin/users")
public class AdminUserController {

    private final UserService userService;

    public AdminUserController(UserService userService) {
        this.userService = userService;
    }

    /** Called by the data service after the super admin approved a request, with the super admin's own token. */
    @PutMapping("/{id}/role")
    public UserProfileResponse changeRole(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id,
                                          @Valid @RequestBody ChangeRoleRequest request) {
        return userService.changeRole(CurrentUser.id(jwt), id, request.role());
    }
}
