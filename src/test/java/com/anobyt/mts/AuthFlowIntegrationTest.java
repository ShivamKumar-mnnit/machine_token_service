package com.anobyt.mts;

import com.anobyt.mts.entity.OtpPurpose;
import com.anobyt.mts.service.email.EmailService;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthFlowIntegrationTest {

    @DynamicPropertySource
    static void mongo(DynamicPropertyRegistry registry) {
        EmbeddedMongo.register(registry);
    }

    private static final String PASSWORD = "Str0ng!Passw0rd";

    @Autowired
    MockMvc mvc;

    @MockitoBean
    EmailService emailService;

    // ------------------------------------------------------------ Method 1: email + password

    @Test
    void signupRequiresOtpThenIssuesTokensAndPasswordLoginWorks() throws Exception {
        String email = uniqueEmail();
        postJson("/api/v1/auth/signup", signupJson("Test User", email, PASSWORD, PASSWORD))
                .andExpect(status().isAccepted());

        // No user yet: password login must fail before verification.
        postJson("/api/v1/auth/login/password", loginJson(email, PASSWORD))
                .andExpect(status().isUnauthorized());

        String otp = lastOtp(email, OtpPurpose.SIGNUP);
        postJson("/api/v1/auth/signup/verify", otpJson(email, "000000".equals(otp) ? "111111" : "000000"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("INVALID_OTP"));

        String body = postJson("/api/v1/auth/signup/verify", otpJson(email, otp))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.user.emailVerified").value(true))
                .andReturn().getResponse().getContentAsString();
        String accessToken = JsonPath.read(body, "$.accessToken");

        // Raw token and "Bearer" token are both accepted.
        mvc.perform(get("/api/v1/auth/verify").header("Authorization", accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.roles[0]").value("USER"));
        mvc.perform(get("/api/v1/auth/verify").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk());

        postJson("/api/v1/auth/login/password", loginJson(email, "Wr0ng!Password"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("INVALID_CREDENTIALS"));
        postJson("/api/v1/auth/login/password", loginJson(email.toUpperCase(), PASSWORD))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty());

        // Duplicate signup is rejected.
        postJson("/api/v1/auth/signup", signupJson("Again", email, PASSWORD, PASSWORD))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("EMAIL_ALREADY_REGISTERED"));
    }

    @Test
    void signupValidatesEmailPasswordStrengthAndConfirmation() throws Exception {
        postJson("/api/v1/auth/signup", signupJson("A", "not-an-email", PASSWORD, PASSWORD))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.email").exists());
        postJson("/api/v1/auth/signup", signupJson("A", uniqueEmail(), "weakpass", "weakpass"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
        postJson("/api/v1/auth/signup", signupJson("A", uniqueEmail(), PASSWORD, PASSWORD + "x"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.passwordConfirmed").value("Passwords do not match"));
    }

    @Test
    void otpIsLockedAfterTooManyWrongAttempts() throws Exception {
        String email = uniqueEmail();
        postJson("/api/v1/auth/signup", signupJson("Lock", email, PASSWORD, PASSWORD)).andExpect(status().isAccepted());
        String otp = lastOtp(email, OtpPurpose.SIGNUP);
        String wrong = "000000".equals(otp) ? "111111" : "000000";
        for (int i = 0; i < 4; i++) {
            postJson("/api/v1/auth/signup/verify", otpJson(email, wrong)).andExpect(jsonPath("$.error").value("INVALID_OTP"));
        }
        postJson("/api/v1/auth/signup/verify", otpJson(email, wrong)).andExpect(jsonPath("$.error").value("OTP_ATTEMPTS_EXCEEDED"));
        // Even the correct code no longer works.
        postJson("/api/v1/auth/signup/verify", otpJson(email, otp)).andExpect(status().isBadRequest());
    }

    // ------------------------------------------------------------ Method 2: email OTP login

    @Test
    void emailOtpLogin() throws Exception {
        String email = registerUser();
        postJson("/api/v1/auth/login/otp/request", emailJson(email)).andExpect(status().isAccepted());
        String otp = lastOtp(email, OtpPurpose.LOGIN);
        postJson("/api/v1/auth/login/otp/verify", otpJson(email, otp))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty());
        // Single use.
        postJson("/api/v1/auth/login/otp/verify", otpJson(email, otp)).andExpect(status().isBadRequest());
    }

    @Test
    void otpRequestForUnknownEmailDoesNotRevealAccountExistence() throws Exception {
        String email = uniqueEmail();
        postJson("/api/v1/auth/login/otp/request", emailJson(email)).andExpect(status().isAccepted());
        postJson("/api/v1/auth/password/forgot", emailJson(email)).andExpect(status().isAccepted());
        verify(emailService, never()).sendOtp(eq(email), any(), any(), any());
    }

    // ------------------------------------------------------------ Forgot password

    @Test
    void forgotPasswordResetsPasswordRevokesSessionsAndNotifies() throws Exception {
        String email = registerUser();
        String login = postJson("/api/v1/auth/login/password", loginJson(email, PASSWORD))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String oldRefresh = JsonPath.read(login, "$.refreshToken");

        postJson("/api/v1/auth/password/forgot", emailJson(email)).andExpect(status().isAccepted());
        String otp = lastOtp(email, OtpPurpose.PASSWORD_RESET);
        // A login OTP must not be accepted for password reset (purpose binding) and vice versa.
        postJson("/api/v1/auth/login/otp/verify", otpJson(email, otp)).andExpect(status().isBadRequest());

        String verify = postJson("/api/v1/auth/password/forgot/verify", otpJson(email, otp))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String resetToken = JsonPath.read(verify, "$.resetToken");

        String newPassword = "N3w!Password99";
        postJson("/api/v1/auth/password/reset", resetJson(resetToken, newPassword, newPassword)).andExpect(status().isOk());
        postJson("/api/v1/auth/password/reset", resetJson(resetToken, newPassword, newPassword))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("INVALID_RESET_TOKEN"));

        postJson("/api/v1/auth/token/refresh", refreshJson(oldRefresh)).andExpect(status().isUnauthorized());
        postJson("/api/v1/auth/login/password", loginJson(email, PASSWORD)).andExpect(status().isUnauthorized());
        postJson("/api/v1/auth/login/password", loginJson(email, newPassword)).andExpect(status().isOk());
        verify(emailService).sendPasswordChanged(eq(email), any());
    }

    // ------------------------------------------------------------ Tokens

    @Test
    void refreshTokenRotationAndReuseDetection() throws Exception {
        String email = registerUser();
        String login = postJson("/api/v1/auth/login/password", loginJson(email, PASSWORD))
                .andReturn().getResponse().getContentAsString();
        String first = JsonPath.read(login, "$.refreshToken");

        String refreshed = postJson("/api/v1/auth/token/refresh", refreshJson(first))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String second = JsonPath.read(refreshed, "$.refreshToken");

        // Reusing the rotated token revokes the whole session, including the newest token.
        postJson("/api/v1/auth/token/refresh", refreshJson(first)).andExpect(status().isUnauthorized());
        postJson("/api/v1/auth/token/refresh", refreshJson(second)).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRevokesRefreshToken() throws Exception {
        String email = registerUser();
        String login = postJson("/api/v1/auth/login/password", loginJson(email, PASSWORD))
                .andReturn().getResponse().getContentAsString();
        String refresh = JsonPath.read(login, "$.refreshToken");
        postJson("/api/v1/auth/logout", refreshJson(refresh)).andExpect(status().isNoContent());
        postJson("/api/v1/auth/token/refresh", refreshJson(refresh)).andExpect(status().isUnauthorized());
    }

    @Test
    void protectedEndpointsReturn401WithoutValidToken() throws Exception {
        mvc.perform(get("/api/v1/auth/verify"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("UNAUTHORIZED"));
        mvc.perform(get("/api/v1/auth/verify").header("Authorization", "garbage"))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/auth/verify").header("Authorization", "Bearer "))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/users/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void meReturnsProfile() throws Exception {
        String email = registerUser();
        String login = postJson("/api/v1/auth/login/password", loginJson(email, PASSWORD))
                .andReturn().getResponse().getContentAsString();
        String access = JsonPath.read(login, "$.accessToken");
        mvc.perform(get("/api/v1/users/me").header("Authorization", access))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.hasPassword").value(true))
                .andExpect(jsonPath("$.linkedProviders").isEmpty());
    }

    @Test
    void jwksIsPublic() throws Exception {
        mvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].d").doesNotExist());
    }

    @Test
    void oauthProviderNotConfiguredReturns503() throws Exception {
        mvc.perform(get("/api/v1/auth/oauth2/google/authorize"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("PROVIDER_NOT_CONFIGURED"));
        mvc.perform(get("/api/v1/auth/oauth2/unknown/authorize")).andExpect(status().isNotFound());
    }

    @Test
    void oauthCallbackWithUnknownStateRedirectsWithError() throws Exception {
        mvc.perform(get("/api/v1/auth/oauth2/google/callback").param("code", "x").param("state", "forged"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "http://localhost:3000/auth/callback?error=invalid_state"));
    }

    // ------------------------------------------------------------ helpers

    private String registerUser() throws Exception {
        String email = uniqueEmail();
        postJson("/api/v1/auth/signup", signupJson("User", email, PASSWORD, PASSWORD)).andExpect(status().isAccepted());
        postJson("/api/v1/auth/signup/verify", otpJson(email, lastOtp(email, OtpPurpose.SIGNUP)))
                .andExpect(status().isCreated());
        return email;
    }

    private String lastOtp(String email, OtpPurpose purpose) {
        ArgumentCaptor<String> code = ArgumentCaptor.forClass(String.class);
        verify(emailService, atLeastOnce()).sendOtp(eq(email), eq(purpose), code.capture(), any());
        return code.getValue();
    }

    private ResultActions postJson(String url, String json) throws Exception {
        return mvc.perform(post(url).contentType(MediaType.APPLICATION_JSON).content(json));
    }

    private static String uniqueEmail() {
        return "user-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
    }

    private static String signupJson(String name, String email, String password, String confirm) {
        return """
                {"name":"%s","email":"%s","password":"%s","confirmPassword":"%s"}""".formatted(name, email, password, confirm);
    }

    private static String loginJson(String email, String password) {
        return """
                {"email":"%s","password":"%s"}""".formatted(email, password);
    }

    private static String otpJson(String email, String otp) {
        return """
                {"email":"%s","otp":"%s"}""".formatted(email, otp);
    }

    private static String emailJson(String email) {
        return """
                {"email":"%s"}""".formatted(email);
    }

    private static String refreshJson(String token) {
        return """
                {"refreshToken":"%s"}""".formatted(token);
    }

    private static String resetJson(String token, String password, String confirm) {
        return """
                {"resetToken":"%s","newPassword":"%s","confirmPassword":"%s"}""".formatted(token, password, confirm);
    }
}
