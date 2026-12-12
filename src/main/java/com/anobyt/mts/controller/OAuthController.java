package com.anobyt.mts.controller;

import com.anobyt.mts.dto.AuthResponse;
import com.anobyt.mts.dto.AuthorizationUrlResponse;
import com.anobyt.mts.dto.OAuthExchangeRequest;
import com.anobyt.mts.entity.OAuthFlowMode;
import com.anobyt.mts.oauth.OAuthService;
import com.anobyt.mts.security.CurrentUser;
import com.anobyt.mts.util.ClientInfo;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

import java.net.URI;

/** Method 3 (Google) and Method 4 (GitHub), plus explicit account linking. {provider} is "google" or "github". */
@RestController
@RequestMapping("/api/v1/auth/oauth2")
public class OAuthController {

    private final OAuthService oauthService;

    public OAuthController(OAuthService oauthService) {
        this.oauthService = oauthService;
    }

    /** Target of the "Continue with Google/GitHub" button: redirects the browser to the provider. */
    @GetMapping("/{provider}/authorize")
    public ResponseEntity<Void> authorize(@PathVariable String provider) {
        String url = oauthService.startAuthorization(provider, OAuthFlowMode.LOGIN, null);
        return redirect(url);
    }

    /** Provider redirects here; we redirect to the frontend with ?code=..., ?status=linked or ?error=... */
    @GetMapping("/{provider}/callback")
    public ResponseEntity<Void> callback(@PathVariable String provider,
                                         @RequestParam(required = false) String code,
                                         @RequestParam(required = false) String state,
                                         @RequestParam(required = false) String error) {
        return redirect(oauthService.handleCallback(provider, code, state, error));
    }

    /** Exchanges the one-time code from the callback redirect for access + refresh tokens. */
    @PostMapping("/exchange")
    public AuthResponse exchange(@Valid @RequestBody OAuthExchangeRequest request, HttpServletRequest http) {
        return oauthService.exchangeLoginCode(request.code(), ClientInfo.from(http));
    }

    /**
     * Explicit linking for a signed-in user. Returns the provider URL as JSON (the frontend calls this
     * with the Authorization header, then navigates the browser to the URL).
     */
    @PostMapping("/{provider}/link")
    public AuthorizationUrlResponse link(@PathVariable String provider, @AuthenticationPrincipal Jwt jwt) {
        return new AuthorizationUrlResponse(oauthService.startAuthorization(provider, OAuthFlowMode.LINK, CurrentUser.id(jwt)));
    }

    private static ResponseEntity<Void> redirect(String url) {
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, URI.create(url).toString())
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }
}
