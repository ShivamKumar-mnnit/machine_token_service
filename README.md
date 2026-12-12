# Anobyt Machine Token Service

Authentication service for Anobyt. Users sign in with one of four methods. The service then issues an **access token** and a **refresh token**. Other Anobyt services check the access token on every request and return `401 Unauthorized` when it is missing or invalid.

- Java 21, Spring Boot 3.5, Spring Security
- MongoDB (Atlas), with unique and TTL indexes created at startup
- Access tokens: JWTs signed with RS256 (15 minutes by default)
- Refresh tokens: opaque, stored only as hashes, rotated on every use, with reuse detection (30 days by default)

## Sign-in methods

| # | Method | Endpoints |
|---|--------|-----------|
| 1 | Email + password (signup verified by email OTP) | `/api/v1/auth/signup`, `/signup/verify`, `/login/password` |
| 2 | Email OTP login (works without a password) | `/api/v1/auth/login/otp/request`, `/login/otp/verify` |
| 3 | Google (OAuth 2.0 + OpenID Connect) | `/api/v1/auth/oauth2/google/authorize` |
| 4 | GitHub (OAuth) | `/api/v1/auth/oauth2/github/authorize` |
| — | Forgot / set password | `/api/v1/auth/password/forgot`, `/forgot/verify`, `/reset` |

## Using the token in other services

Every request to a protected service sends the access token in the `Authorization` header. Both forms are accepted:

```
Authorization: eyJhbGciOiJSUzI1NiIs...
Authorization: Bearer eyJhbGciOiJSUzI1NiIs...
```

A downstream service can check the token in one of two ways.

**Option A: call this service (simplest).**

```
GET /api/v1/auth/verify
Authorization: <token>
```

- **200** returns the user:
  ```json
  {"active":true,"userId":"…","email":"…","name":"…","roles":["USER"],"issuedAt":"…","expiresAt":"…"}
  ```
- **401** means the token is missing, malformed, expired, or wrongly signed, or the user is disabled, or the password changed after the token was issued.

**Option B: verify locally (faster, no network call).**

1. Fetch the public keys from `GET /.well-known/jwks.json`.
2. Check the RS256 signature, `exp`, `iss` (= `APP_ISSUER`), `aud` (contains `JWT_AUDIENCE`) and `token_use == "access"`.

Claims: `sub` (user id), `email`, `name`, `roles`, `jti`. Option B does not see disabled users or password changes until the token expires (at most 15 minutes).

## API reference

All request and response bodies are JSON. Errors have this shape:

```json
{"timestamp":"…","status":400,"error":"INVALID_OTP","message":"…","path":"…","fieldErrors":{…}}
```

The `fieldErrors` field appears only on validation errors.

### Method 1: email + password

| Step | Request | Response |
|------|---------|----------|
| Sign up | `POST /api/v1/auth/signup` `{name, email, password, confirmPassword}` | `202`. OTP emailed; no account exists yet |
| Resend OTP | `POST /api/v1/auth/signup/resend-otp` `{email}` | `202` |
| Verify OTP | `POST /api/v1/auth/signup/verify` `{email, otp}` | `201` with tokens. Account created and email marked verified |
| Log in | `POST /api/v1/auth/login/password` `{email, password}` | `200` with tokens |

Password rules: 8–128 characters, with at least one upper-case letter, one lower-case letter, one digit and one special character. Passwords are hashed with **Argon2id**.

The two-screen login (enter email, then choose "Continue with password" or "Login with email OTP") is a frontend flow. The backend needs only the final call for the chosen method.

### Method 2: email OTP

| Step | Request | Response |
|------|---------|----------|
| Request code | `POST /api/v1/auth/login/otp/request` `{email}` | `202`. Always the same response, so it doesn't reveal which emails have accounts |
| Verify code | `POST /api/v1/auth/login/otp/verify` `{email, otp}` | `200` with tokens |

### Forgot password / set password

| Step | Request | Response |
|------|---------|----------|
| Request code | `POST /api/v1/auth/password/forgot` `{email}` | `202` (generic) |
| Verify code | `POST /api/v1/auth/password/forgot/verify` `{email, otp}` | `200` `{resetToken, expiresIn}` |
| Set password | `POST /api/v1/auth/password/reset` `{resetToken, newPassword, confirmPassword}` | `200`. All sessions signed out; notification email sent |

Users who signed up with Google or GitHub use this same flow to add a password. The OTP proves they own the email.

### Methods 3 and 4: Google / GitHub

1. The "Continue with Google/GitHub" button links to `GET /api/v1/auth/oauth2/{google|github}/authorize`. This redirects to the provider.
2. The provider redirects back to `/api/v1/auth/oauth2/{provider}/callback`. The service validates the state, exchanges the code (with PKCE), and validates the identity:
   - **Google:** ID token signature, issuer, audience, expiry and nonce; the email must be verified.
   - **GitHub:** the verified primary email from `/user/emails`.
3. The browser is redirected to `OAUTH_FRONTEND_REDIRECT_URL`:
   - `?code=<one-time code>&provider=google` on success
   - `?error=<code>` on failure. Possible codes: `invalid_state`, `access_denied`, `email_not_verified`, `account_exists_link_required`, `account_disabled`, `provider_error`, `invalid_id_token`, `server_error`.
4. The frontend calls `POST /api/v1/auth/oauth2/exchange` `{code}` and gets the tokens back. The code is single-use and expires after 2 minutes. Tokens never appear in a URL.

Identities are stored in `auth_identities`, keyed by **provider + provider user ID** (not email).

**Account linking:** an account is **never** linked automatically just because the email matches. If a Google/GitHub email belongs to an existing account, the callback returns `error=account_exists_link_required`. The user then has to:

1. Sign in with their existing method.
2. Call `POST /api/v1/auth/oauth2/{provider}/link` with their access token. This returns `{authorizationUrl}`.
3. Open that URL in the browser. On success they are redirected back with `?status=linked&provider=…`.

### Sessions and profile

| Request | Notes |
|---------|-------|
| `POST /api/v1/auth/token/refresh` `{refreshToken}` | Returns a new pair. The old refresh token stops working, and reusing it revokes the whole session |
| `POST /api/v1/auth/logout` `{refreshToken}` | `204`. Revokes that session |
| `POST /api/v1/auth/logout-all` *(auth)* | `204`. Revokes every session for the user |
| `GET /api/v1/users/me` *(auth)* | Profile, `hasPassword`, linked providers |
| `GET /.well-known/jwks.json` | Public signing keys |
| `GET /actuator/health` | Health check |

Successful logins return:

```json
{
  "accessToken": "…",
  "tokenType": "Bearer",
  "expiresIn": 900,
  "refreshToken": "…",
  "refreshExpiresIn": 2592000,
  "user": {"id": "…", "name": "…", "email": "…", "emailVerified": true, "roles": ["USER"]}
}
```

## Security notes

- OTPs are 6 digits and bound to one purpose (`SIGNUP`, `LOGIN` or `PASSWORD_RESET`).
  - They expire after 10 minutes and allow 5 attempts.
  - Only one is active at a time, with a 60-second cooldown between requests.
  - They are stored as an HMAC (keyed by `OTP_SECRET`), never in plain text.
- Refresh tokens, reset tokens, OAuth state and login codes are stored only as SHA-256 hashes, and are single-use where it applies.
- Password login runs the hash check even for unknown emails, so response timing doesn't reveal which accounts exist.
- MongoDB TTL indexes delete expired OTPs, pending signups, OAuth states and one-time tokens automatically. Refresh tokens are kept 7 days past expiry so reuse can still be detected.
- Single-use checks (OTP consumption, refresh-token rotation, OAuth state, reset and login codes) are atomic MongoDB operations, so two concurrent requests can't both succeed.

## Running locally

**Prerequisites:** JDK 21+. No database install is needed; the app uses MongoDB Atlas.

All secrets come from environment variables, and [application.yml](src/main/resources/application.yml) contains none. For local development:

1. Copy [.env.example](.env.example) to `.env`. The file is git-ignored, and the app loads it automatically.
2. Fill in at least `MONGODB_URI` and `OTP_SECRET`.
3. In Atlas, allow your IP address under **Network Access**.
4. Start the app on port 8080:

```bash
./mvnw spring-boot:run                # Windows: mvnw.cmd spring-boot:run
```

For email, choose one of these settings:

- `MAIL_MODE=log` prints emails and OTPs to the console instead of sending them.
- Real SMTP settings send through `anobyt@anobyt.in`.
- The Mailpit values shown in `.env.example` (`docker compose up -d`) send to Mailpit instead.

**Postman:** import [postman/machine-token-service.postman_collection.json](postman/machine-token-service.postman_collection.json).

- Set the `email` variable.
- Paste each OTP into the `otp` variable.
- Tokens are saved into the collection variables automatically.

If `JWT_PRIVATE_KEY` is empty, the app generates an **ephemeral** signing key, and tokens become invalid on restart.

### Email sender

All OTP and security emails are sent **from `Anobyt <anobyt@anobyt.in>`** as no-reply messages:

- Each message carries `Auto-Submitted: auto-generated` and `X-Auto-Response-Suppress: All`, so auto-responders don't reply.
- Each body ends with a "please do not reply" footer.

Configure the mailbox's SMTP server with `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME` and `MAIL_PASSWORD`:

- Port 587 uses STARTTLS: set `MAIL_STARTTLS=true` and `MAIL_SSL=false`.
- Port 465 uses SSL: set `MAIL_STARTTLS=false` and `MAIL_SSL=true`.

Run the tests. They use an embedded MongoDB that is downloaded automatically on the first run, never Atlas, and need no Docker:

```bash
./mvnw test
```

## Deploying (Render)

- **Branches:** `release` deploys to Render for testing. `main` is production. Merge `release` into `main` after testing.
- **Steps:**
  1. In MongoDB Atlas, go to **Network Access** and allow `0.0.0.0/0`. Render has no fixed outbound IP on most plans, so it can't be allow-listed by address.
  2. Create a **Web Service** from this repo with runtime **Docker** (it uses the [Dockerfile](Dockerfile)) and the branch set to `release`.
  3. Set the environment variables from [.env.example](.env.example). At minimum:
     - `MONGODB_URI`, `MONGODB_DATABASE`
     - `APP_ISSUER`: the service's public URL, e.g. `https://mts.onrender.com`
     - `JWT_PRIVATE_KEY`: generate with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`
     - `OTP_SECRET`: generate with `openssl rand -base64 32`
     - `MAIL_MODE=smtp` and the SMTP settings
     - `CORS_ALLOWED_ORIGINS`, `OAUTH_FRONTEND_REDIRECT_URL`
     - Google/GitHub client IDs and secrets, with the redirect URIs pointing at `https://<host>/api/v1/auth/oauth2/{google|github}/callback`
  4. Set the health check path to `/actuator/health`.
- **Port:** Render sets `PORT`, and the app reads it automatically.

## Project structure

```
src/main/java/com/anobyt/mts
├── config/        AppProperties, password encoder, HTTP client
├── controller/    Auth, Password, OAuth, Token (verify + JWKS), User
├── dto/           Request/response records + validation annotations
├── entity/        MongoDB documents and enums
├── exception/     ApiException, OAuthFlowException, global handler
├── mapper/        Entity → DTO mapping
├── oauth/         Google/GitHub clients, OAuth flow, account linking
├── repository/    Spring Data repositories
├── security/      Security config, JWT keys/signing/validation, 401 handling
├── service/       Signup/login, OTP, refresh tokens, password reset, email
└── util/          Token hashing, email normalisation, client info
postman/           Postman collection covering every endpoint
```

MongoDB collections: `users`, `auth_identities`, `pending_signups`, `otp_codes`, `refresh_tokens`, `one_time_tokens`, `oauth_states`.

## License

[MIT](LICENSE)
