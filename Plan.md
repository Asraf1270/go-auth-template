# Go Auth Starter Template
## Complete Technical Documentation

**Version:** 1.0.0  
**Project Type:** Reusable Go Authentication Starter Template  
**Architecture:** Modular Monolith  
**Database:** PostgreSQL  
**Primary Goal:** Build once, reuse across multiple projects.

---

# 1. Project Overview

## 1.1 Introduction

Go Auth Starter Template is a reusable authentication system built with Go. It is designed to serve as a GitHub Template Repository that developers can use to start new projects without rebuilding authentication and security functionality from scratch.

The project follows a **Thin Core + Flat Profile + Modular Extensions** philosophy.

The core authentication system provides essential functionality, while optional modules allow individual projects to implement additional requirements without unnecessarily complicating the core.

Examples of projects that could use this template:

- OpenShelf
- Badhan
- StudyFlow
- Other websites, Android applications and REST API projects.

## 1.2 Main Objectives

1. Build authentication functionality once and reuse it.
2. Provide a secure and maintainable authentication foundation.
3. Keep project-specific user profile fields customizable.
4. Support multiple frontend platforms through REST APIs.
5. Keep verification systems optional.
6. Provide session and account security management.
7. Include a basic default authorization system.
8. Allow advanced authorization when required.
9. Maintain complete ownership of the source code.
10. Provide comprehensive API and developer documentation.

## 1.3 Core Philosophy

The architecture consists of three independent concepts:

| Component | Responsibility |
|---|---|
| Authentication | Establish and manage user identity |
| Verification | Verify email, phone or personal identity |
| Authorization | Determine what an authenticated user can access |

Authentication is mandatory. Verification and advanced authorization are configurable extensions.

---

# 2. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Go |
| Backend architecture | Modular Monolith |
| API style | REST API |
| Database | PostgreSQL |
| Database access | database/sql or sqlc |
| Authentication | JWT access tokens |
| Refresh tokens | Cryptographically random opaque tokens |
| Password hashing | Argon2id |
| Configuration | Environment variables |
| Validation | Go validation package |
| Email | Optional SMTP / email provider |
| API documentation | OpenAPI 3.x |
| Testing | Go testing |
| Containerization | Docker |
| CI/CD | GitHub Actions |
| Version control | Git and GitHub |

Dependencies should be selected carefully. Avoid unnecessary libraries and external authentication framework lock-in.

---

# 3. System Architecture

## 3.1 Architecture Overview

The application follows a modular monolithic architecture.

Each module has its own responsibilities and communicates through well-defined interfaces.

```text
                  CLIENT APPLICATIONS
          ┌──────────┬──────────┬──────────┐
          │ Website  │ Android  │ Other API│
          └──────────┴──────────┴──────────┘
                         |
                         v
                    REST API
                         |
                  Middleware Layer
                         |
             ┌───────────┴───────────┐
             │                       │
       Authentication          Authorization
             │                       │
             └───────────┬───────────┘
                         |
                 Application Core
                         |
       ┌─────────────────┼─────────────────┐
       │                 │                 │
    Security           Session           Profile
       │                 │                 │
       └─────────────────┼─────────────────┘
                         |
                  PostgreSQL
                         |
              Optional Extensions
                         |
              ┌──────────┼──────────┐
              │          │          │
          Verification  RBAC     Email Provider
```

## 3.2 Module Classification

### Mandatory Core Modules

- Authentication
- Account Security
- Session Management
- Basic Authorization
- Profile Management
- Database
- Configuration
- Middleware
- API Server

### Optional Modules

- Email Verification
- Phone OTP Verification
- Personal Identity Verification
- Advanced RBAC
- Social Login
- Two-Factor Authentication
- Email Notifications

Optional modules must not introduce mandatory dependencies into the authentication core.

---

# 4. Project Directory Structure

Recommended structure:

```text
go-auth-template/
│
├── cmd/
│   └── api/
│       └── main.go
│
├── internal/
│   │
│   ├── auth/
│   │   ├── handler.go
│   │   ├── service.go
│   │   ├── repository.go
│   │   ├── model.go
│   │   └── dto.go
│   │
│   ├── security/
│   │   ├── password.go
│   │   ├── login_attempt.go
│   │   ├── account_status.go
│   │   └── service.go
│   │
│   ├── session/
│   │   ├── handler.go
│   │   ├── service.go
│   │   ├── repository.go
│   │   └── model.go
│   │
│   ├── authorization/
│   │   ├── handler.go
│   │   ├── service.go
│   │   ├── repository.go
│   │   ├── middleware.go
│   │   └── model.go
│   │
│   ├── profile/
│   │   ├── handler.go
│   │   ├── service.go
│   │   ├── repository.go
│   │   └── model.go
│   │
│   ├── middleware/
│   │   ├── authentication.go
│   │   ├── authorization.go
│   │   ├── rate_limit.go
│   │   ├── cors.go
│   │   └── recovery.go
│   │
│   ├── config/
│   │   └── config.go
│   │
│   ├── database/
│   │   └── database.go
│   │
│   ├── mailer/
│   │   ├── interface.go
│   │   └── smtp.go
│   │
│   └── server/
│       ├── router.go
│       └── server.go
│
├── modules/
│   └── verification/
│       ├── interface.go
│       ├── email/
│       ├── otp/
│       └── identity/
│
├── migrations/
│
├── docs/
│   ├── README.md
│   ├── architecture/
│   ├── api/
│   ├── database/
│   ├── security/
│   └── development/
│
├── tests/
│   ├── integration/
│   └── e2e/
│
├── scripts/
│   └── rename.sh
│
├── .github/
│   └── workflows/
│       └── ci.yml
│
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── Makefile
├── openapi.yaml
├── go.mod
├── go.sum
└── README.md
```

The verification directory contains optional modules. Projects that do not need verification should not have to enable or configure them.

---

# 5. Authentication Module

Authentication is the primary module of the system.

It handles:

- User registration.
- User login.
- Credential validation.
- Access token generation.
- Refresh token integration.
- Authenticated user information.
- Logout.

## 5.1 Registration

Endpoint:

`POST /api/v1/auth/register`

Request:

```json
{
  "email": "user@example.com",
  "password": "StrongPassword123",
  "profile": {
    "full_name": "Example User",
    "phone": "01700000000"
  }
}
```

Registration workflow:

1. Validate request data.
2. Normalize the email address.
3. Check whether the account already exists.
4. Validate password requirements.
5. Hash the password using Argon2id.
6. Begin database transaction.
7. Create the user.
8. Create the associated profile.
9. Assign the default `user` role.
10. Commit transaction.
11. Return the appropriate response.

User and profile creation must be atomic.

## 5.2 Login

Endpoint:

`POST /api/v1/auth/login`

Request:

```json
{
  "email": "user@example.com",
  "password": "StrongPassword123"
}
```

Workflow:

1. Validate credentials.
2. Check account status.
3. Check login attempt restrictions.
4. Verify password hash.
5. Create a new session.
6. Generate access token.
7. Generate refresh token.
8. Store the refresh token hash.
9. Return authentication information.

## 5.3 Current User

Endpoint:

`GET /api/v1/auth/me`

Returns the authenticated user's information.

Example:

```json
{
  "id": 1,
  "email": "user@example.com",
  "role": "user",
  "profile": {
    "full_name": "Example User",
    "phone": "01700000000"
  }
}
```

Never return password hashes, refresh tokens or internal security information.

---

# 6. Account Security Module

Account security is a mandatory core module.

## 6.1 Required Features

| Feature | Description |
|---|---|
| Password hashing | Argon2id |
| Change password | Change password after authentication |
| Password validation | Enforce password requirements |
| Login attempt tracking | Track failed authentication attempts |
| Temporary throttling | Slow or temporarily block repeated failed attempts |
| Account suspension | Deactivate an account |
| Session revocation | Revoke active sessions |
| Secure token handling | Protect access and refresh tokens |

## 6.2 Password Management

### Change Password

`POST /api/v1/auth/change-password`

Request:

```json
{
  "current_password": "OldPassword123",
  "new_password": "NewPassword456"
}
```

Requirements:

- Verify the current password.
- Validate the new password.
- Hash the new password.
- Update the password securely.
- Revoke existing sessions, except where an explicitly designed policy permits otherwise.
- Require reauthentication before issuing new sessions.

### Password Requirements

Configurable defaults:

- Minimum 8 characters.
- Maximum length supported safely by the hashing implementation.
- Reject commonly compromised passwords where a suitable password-blocklist service is available.
- Never store plaintext passwords.

## 6.3 Failed Login Protection

Track:

- Failed login attempts.
- Account identifier.
- IP address.
- Attempt timestamp.
- Temporary restriction expiration.

Use progressive throttling and avoid permanent account lockout caused by repeated unauthorized attempts.

## 6.4 Account Status

Initially support:

```text
active
suspended
disabled
```

Only active accounts should be allowed to authenticate.

Account suspension must also revoke existing sessions.

---

# 7. Session Management Module

Session management is a mandatory core module.

The system should support multiple devices and multiple concurrent sessions.

## 7.1 Session Features

- Create session after successful login.
- Generate refresh token.
- Store hashed refresh token.
- Track device information.
- Track IP address.
- Track user agent.
- Refresh access token.
- Rotate refresh token.
- Logout from current device.
- Logout from all devices.
- View active sessions.
- Revoke individual sessions.

## 7.2 Session Lifecycle

```text
Successful Login
       |
       v
Create Session
       |
       v
Generate Tokens
       |
       v
Store Refresh Token Hash
       |
       v
Return Tokens
       |
       v
Access Token Expires
       |
       v
Refresh Request
       |
       v
Validate Refresh Token
       |
       v
Rotate Refresh Token
       |
       v
Issue New Access Token
```

If a previously rotated refresh token is reused, revoke the associated token family and require the user to authenticate again.

## 7.3 Session Database

Table: `auth_sessions`

| Column | Type | Description |
|---|---|---|
| id | UUID | Session identifier |
| user_id | BIGINT | Associated user |
| refresh_token_hash | TEXT | Hashed refresh token |
| device_name | TEXT | Device name |
| ip_address | INET | IP address |
| user_agent | TEXT | Client information |
| expires_at | TIMESTAMPTZ | Expiration |
| revoked_at | TIMESTAMPTZ | Revocation time |
| created_at | TIMESTAMPTZ | Creation time |
| last_used_at | TIMESTAMPTZ | Last activity |

Use a separate token-family identifier or equivalent tracking mechanism to detect refresh-token reuse.

## 7.4 Session API

| Method | Endpoint | Description |
|---|---|---|
| POST | `/auth/refresh` | Refresh tokens |
| POST | `/auth/logout` | Logout current session |
| POST | `/auth/logout-all` | Logout all sessions |
| GET | `/auth/sessions` | List user sessions |
| DELETE | `/auth/sessions/{id}` | Revoke selected session |

Users must only be able to revoke their own sessions unless an authorized administrative operation is explicitly implemented.

---

# 8. Authorization Module

Authorization is included in the core with a simple default role system.

The goal is to avoid forcing every project to implement complex role and permission management.

## 8.1 Default Authorization

Every newly registered user receives:

```text
role = user
```

Default roles:

```text
user
```

The initial version supports:

- Public endpoints.
- Authenticated endpoints.
- Default user access.
- Resource ownership checks.

## 8.2 Default Configuration

```env
AUTH_DEFAULT_ROLE=user
AUTHORIZATION_ENABLED=true
RBAC_ENABLED=false
```

The basic user role is always available.

## 8.3 Optional Advanced RBAC

When a project needs additional roles, it can enable the advanced authorization module.

Example roles:

```text
user
admin
moderator
volunteer
super_admin
```

Possible database tables:

- `roles`
- `permissions`
- `user_roles`
- `role_permissions`

Example:

| Role | Permission |
|---|---|
| user | view_own_profile |
| user | update_own_profile |
| admin | manage_users |
| admin | view_reports |
| super_admin | manage_system |

Projects can define their own roles and permissions.

## 8.4 Authorization Rules

1. Never trust role information sent by the client.
2. Authorization must be checked on the backend.
3. Users must not access other users' private resources.
4. Administrative permissions must be explicitly assigned.
5. Default users must never automatically receive administrative privileges.

---

# 9. Profile Management Module

The authentication core should not contain project-specific profile fields.

Use a separate `profiles` table.

## 9.1 Database Design

```sql
CREATE TABLE profiles (
    user_id BIGINT PRIMARY KEY
        REFERENCES users(id) ON DELETE CASCADE,

    full_name TEXT NOT NULL,
    phone TEXT,

    extra JSONB NOT NULL DEFAULT '{}'::jsonb,

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

## 9.2 Customization Example

OpenShelf might need:

```json
{
  "full_name": "Example User",
  "student_id": "2024001",
  "department": "Applied Mathematics"
}
```

Badhan might need:

```json
{
  "full_name": "Example User",
  "blood_group": "B+",
  "district": "Dhaka"
}
```

These are examples of project-specific customization.

## 9.3 Profile API

| Method | Endpoint | Description |
|---|---|---|
| GET | `/profile` | Get current profile |
| PATCH | `/profile` | Update current profile |

Projects should customize their profile model and migration without changing the authentication core.

The `extra` JSONB field should not replace explicit columns for frequently queried or strongly validated data.

---

# 10. Optional Verification Module

Verification is deliberately excluded from mandatory authentication functionality.

Different applications have different verification requirements.

One project might need email verification, another might need phone OTP, and another might not require verification at all.

## 10.1 Supported Verification Types

| Verification | Purpose |
|---|---|
| Email | Verify email ownership |
| Phone OTP | Verify phone number |
| Personal identity | Verify personal identity |
| Organization | Verify membership or organizational affiliation |

## 10.2 Verification Architecture

Define a common verification interface.

Each verification provider implements its own logic.

Conceptual interface:

```go
type VerificationProvider interface {
    Send(ctx context.Context, userID int64) error
    Verify(ctx context.Context, input VerifyInput) error
}
```

The interface is illustrative; its final contract should accommodate the different requirements of email, OTP and identity verification.

## 10.3 Project Configuration

Example: Email verification enabled.

```env
VERIFICATION_ENABLED=true
VERIFICATION_PROVIDER=email
```

Example: Phone OTP enabled.

```env
VERIFICATION_ENABLED=true
VERIFICATION_PROVIDER=otp
```

Example: No verification.

```env
VERIFICATION_ENABLED=false
```

## 10.4 Important Rules

- Verification must be independent of core authentication.
- Each verification method must have its own validation rules.
- Tokens and OTPs must expire.
- One-time verification credentials must not be reusable.
- Sensitive verification data must be protected.
- Projects must decide which features require verified accounts.
- Verification status must not be assumed from account activation status.

---

# 11. Database Architecture

## 11.1 Core Tables

### users

Stores authentication identity and account status.

```sql
CREATE TABLE users (
    id BIGSERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### profiles

Stores customizable user information.

### auth_sessions

Stores active and revoked authentication sessions.

### roles

Stores default and project-specific roles.

### user_roles

Associates users with roles.

The default role is `user`.

### login_attempts

Tracks failed login attempts and temporary restrictions.

### audit_logs

Stores security-related events.

## 11.2 Optional Tables

Depending on enabled modules:

| Table | Module |
|---|---|
| verification_tokens | Email verification |
| otp_requests | OTP verification |
| identity_verifications | Identity verification |
| permissions | Advanced RBAC |
| role_permissions | Advanced RBAC |
| password_history | Optional password history |

## 11.3 Database Rules

- Use foreign keys.
- Use appropriate indexes.
- Use transactions for multi-table operations.
- Use UTC timestamps.
- Use parameterized SQL.
- Store token hashes, not plaintext tokens.
- Define database constraints.
- Provide both up and down migrations.
- Use UUIDs for session identifiers.

---

# 12. API Architecture

## 12.1 API Versioning

All API endpoints should use:

```text
/api/v1/
```

Example:

```text
POST /api/v1/auth/login
```

## 12.2 Core API Endpoints

### Authentication

| Method | Endpoint |
|---|---|
| POST | `/auth/register` |
| POST | `/auth/login` |
| POST | `/auth/logout` |
| POST | `/auth/logout-all` |
| POST | `/auth/refresh` |
| GET | `/auth/me` |

### Account Security

| Method | Endpoint |
|---|---|
| POST | `/auth/change-password` |

### Session Management

| Method | Endpoint |
|---|---|
| GET | `/auth/sessions` |
| DELETE | `/auth/sessions/{id}` |

### Profile Management

| Method | Endpoint |
|---|---|
| GET | `/profile` |
| PATCH | `/profile` |

### System

| Method | Endpoint |
|---|---|
| GET | `/health` |
| GET | `/ready` |

Verification and advanced RBAC endpoints should only be registered when their corresponding modules are enabled.

## 12.3 Standard API Response

Successful response:

```json
{
  "success": true,
  "message": "Operation completed successfully.",
  "data": {}
}
```

Error response:

```json
{
  "success": false,
  "message": "Invalid request.",
  "errors": [
    {
      "field": "email",
      "message": "Invalid email address."
    }
  ]
}
```

Use appropriate HTTP status codes.

Common codes:

- 200: Success
- 201: Created
- 204: No content
- 400: Bad request
- 401: Unauthorized
- 403: Forbidden
- 404: Not found
- 409: Conflict
- 422: Validation error
- 429: Too many requests
- 500: Internal server error

Never expose internal database errors or sensitive authentication details in API responses.

---

# 13. Security Architecture

Security must be implemented from the beginning.

## 13.1 Password Security

- Use Argon2id.
- Use unique salts through the hashing implementation.
- Never store plaintext passwords.
- Never log passwords.
- Rehash passwords when security parameters change.

## 13.2 Token Security

Access tokens:

- Short-lived.
- Recommended initial lifetime: 5–15 minutes.
- Signed using a securely managed key.
- Validate issuer, audience, expiration and allowed signing algorithm.

Refresh tokens:

- Cryptographically random.
- Stored as hashes in the database.
- Rotated after successful use.
- Revocable.
- Bound to individual sessions.

## 13.3 Browser Security

When using cookies:

- HttpOnly.
- Secure.
- Appropriate SameSite configuration.
- CSRF protection for state-changing requests.

For Android or other clients, define an appropriate secure token-storage strategy.

## 13.4 API Security

- CORS allowlist.
- Request validation.
- Rate limiting.
- SQL injection protection.
- Secure HTTP headers.
- Request size limits.
- Proper error handling.
- Graceful shutdown.

## 13.5 Secret Management

Never commit:

- Database passwords.
- JWT signing keys.
- SMTP credentials.
- API keys.
- Production secrets.

Only commit dummy values in `.env.example`.

---

# 14. Configuration System

Use environment variables.

Example:

```env
# Application
APP_NAME=GoAuth
APP_ENV=development
APP_PORT=8080
APP_DEBUG=true

# Database
DB_HOST=localhost
DB_PORT=5432
DB_USER=postgres
DB_PASSWORD=
DB_NAME=go_auth
DB_SSLMODE=disable

# Authentication
AUTH_DEFAULT_ROLE=user
AUTHORIZATION_ENABLED=true

# Tokens
ACCESS_TOKEN_TTL=15m
REFRESH_TOKEN_TTL=720h

# Security
PASSWORD_MIN_LENGTH=8
LOGIN_MAX_ATTEMPTS=5
LOGIN_LOCKOUT_DURATION=15m

# Verification
VERIFICATION_ENABLED=false

# Optional mailer
MAIL_ENABLED=false
SMTP_HOST=
SMTP_PORT=
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_FROM=
```

Production configuration must use secure defaults and validate required environment variables at startup.

Configuration should be documented, including which settings are mandatory and which are optional.

---

# 15. API Documentation Strategy

Documentation is a major part of this project because other repositories will consume its APIs.

Maintain documentation inside the repository.

Recommended structure:

```text
docs/
│
├── README.md
│
├── architecture/
│   ├── SystemArchitecture.md
│   ├── AuthenticationFlow.md
│   └── ModuleArchitecture.md
│
├── api/
│   ├── Authentication.md
│   ├── Registration.md
│   ├── AccountSecurity.md
│   ├── SessionManagement.md
│   ├── ProfileManagement.md
│   ├── Authorization.md
│   ├── Verification.md
│   ├── ErrorResponses.md
│   └── HealthCheck.md
│
├── database/
│   ├── DatabaseSchema.md
│   └── MigrationGuide.md
│
├── security/
│   ├── SecurityPolicy.md
│   └── TokenManagement.md
│
└── development/
    ├── Installation.md
    ├── Configuration.md
    ├── Customization.md
    ├── Testing.md
    └── Deployment.md
```

## 15.1 Documentation Requirements

Every API documentation file should include:

1. Endpoint name.
2. HTTP method.
3. URL.
4. Authentication requirements.
5. Request headers.
6. Request body.
7. Request validation.
8. Successful response.
9. Error responses.
10. HTTP status codes.
11. Security considerations.
12. Usage examples.

## 15.2 OpenAPI

Maintain:

```text
openapi.yaml
```

The OpenAPI specification should describe the currently implemented API, not planned or unavailable endpoints.

Keep it synchronized with actual implementation.

---

# 16. Testing Strategy

Testing is mandatory before releasing the template.

## 16.1 Unit Tests

Test:

- Password hashing.
- Password comparison.
- Token generation.
- Token validation.
- Account status validation.
- Login attempt restrictions.
- Session expiration.
- Authorization checks.

## 16.2 Integration Tests

Test:

- Registration.
- Login.
- Duplicate email registration.
- Invalid credentials.
- Password changes.
- Session creation.
- Session revocation.
- Refresh token rotation.
- Refresh token reuse detection.
- Profile updates.
- Role assignment.

## 16.3 Security Tests

Test:

- Expired access tokens.
- Invalid JWT signatures.
- Invalid refresh tokens.
- Unauthorized session access.
- Repeated login attempts.
- Suspended account access.
- Privilege escalation attempts.
- Cross-user resource access.

## 16.4 CI/CD

GitHub Actions should automatically run:

1. Formatting checks.
2. `go vet`.
3. Unit tests.
4. Integration tests.
5. Race detector.
6. Dependency/security checks.
7. Build verification.

---

# 17. Development Roadmap

The project should be developed milestone by milestone.

| Phase | Milestone | Deliverable |
|---|---|---|
| 01 | Project Foundation | Go structure and configuration |
| 02 | Database Foundation | PostgreSQL and migrations |
| 03 | Registration | User and profile creation |
| 04 | Login | Credential verification |
| 05 | Account Security | Password and login protection |
| 06 | Session Management | Refresh and session handling |
| 07 | Basic Authorization | Default user role |
| 08 | Profile Management | Profile APIs |
| 09 | Security Hardening | Rate limiting and security checks |
| 10 | Testing | Automated tests |
| 11 | API Documentation | OpenAPI and Markdown docs |
| 12 | Docker and CI/CD | Deployment preparation |
| 13 | Template Preparation | GitHub reusable template |

Optional future milestones:

- Email verification.
- Phone OTP verification.
- Personal identity verification.
- Advanced RBAC.
- Google/GitHub login.
- Two-factor authentication.

## 17.1 Milestone Documentation Rule

After completing every milestone:

1. Update the relevant Markdown documentation.
2. Update the OpenAPI specification.
3. Document database changes.
4. Add request and response examples.
5. Add or update automated tests.
6. Update the changelog.
7. Commit the completed milestone.

Do not wait until the end of the project to write documentation.

---

# 18. GitHub Template Repository

This project should be published as a GitHub Template Repository.

## 18.1 Repository Requirements

- Professional README.
- MIT or another selected open-source license.
- `.gitignore`.
- `.env.example`.
- CONTRIBUTING.md.
- SECURITY.md.
- CODE_OF_CONDUCT.md.
- Issue templates.
- Pull request template.
- GitHub Actions.
- Version tags and releases.

## 18.2 New Project Workflow

1. Open the Go Auth Starter Template repository.
2. Click **Use this template**.
3. Create a new repository.
4. Clone the repository.
5. Rename the Go module.
6. Update application configuration.
7. Configure PostgreSQL.
8. Customize the profile model.
9. Run database migrations.
10. Start the API server.
11. Run tests.
12. Integrate the APIs with the new frontend.

## 18.3 Customization Rules

A new project should primarily need to customize:

- Application name.
- Go module path.
- Profile fields.
- Database configuration.
- Default role, if needed.
- Optional verification modules.
- Optional advanced authorization.
- Email or other external providers.

The core authentication and session security implementation should remain stable.

---

# 19. Versioning and Maintenance

Use semantic versioning:

```text
MAJOR.MINOR.PATCH
```

Examples:

- `v1.0.0` — Initial stable release.
- `v1.1.0` — New backward-compatible functionality.
- `v1.1.1` — Bug fixes.
- `v2.0.0` — Breaking architectural or API changes.

Maintain a `CHANGELOG.md`.

Database migrations should be version-controlled and should never silently modify existing production data.

---

# 20. Final Architectural Decisions

The following table defines the approved initial architecture.

| Decision | Final Choice |
|---|---|
| Project name | Go Auth Starter Template |
| Language | Go |
| Architecture | Modular Monolith |
| Database | PostgreSQL |
| API | REST API |
| Authentication | Core |
| Account Security | Core |
| Session Management | Core |
| Profile Management | Core |
| Default role | `user` |
| Basic Authorization | Core |
| Advanced RBAC | Optional |
| Email Verification | Optional |
| Phone OTP | Optional |
| Personal Verification | Optional |
| Social Login | Future optional module |
| Two-Factor Authentication | Future optional module |
| API documentation | Markdown + OpenAPI |
| Testing | Unit + Integration + E2E |
| Deployment | Docker |
| Repository | GitHub Template Repository |

---

# 21. Final Design Principles

The project must follow these principles throughout development:

1. **Security First:** Security is not an optional extension.
2. **Thin Core:** Keep mandatory functionality small and stable.
3. **Modularity:** Optional functionality must not complicate the core.
4. **Reusability:** New projects should be able to adopt the template easily.
5. **Customizable Profiles:** Business-specific user information must remain separate from authentication identity.
6. **Default Simplicity:** Every registered user receives the default `user` role.
7. **Independent Verification:** Authentication must not depend on a particular verification method.
8. **Session Security:** Sessions and refresh tokens must be independently manageable and revocable.
9. **Documentation First:** Every completed milestone must have updated documentation.
10. **Testability:** Every core security feature must have automated tests.
11. **No Unnecessary Dependencies:** Prefer clear Go code and small, well-defined interfaces.
12. **Full Ownership:** The developer must be able to modify every part of the implementation.

---

# Conclusion

Go Auth Starter Template aims to provide a reusable, secure and maintainable authentication foundation for multiple software projects.

Its core responsibility is to manage user identity, credentials, account security, sessions and basic authorization.

Verification methods, advanced roles and other authentication-related functionality should remain independent and optional.

The ultimate goal is simple:

**Build the authentication foundation once. Reuse it across projects. Customize only what each project needs.**
