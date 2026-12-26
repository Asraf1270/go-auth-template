# Database Schema

## Core Tables

### users
Stores authentication identity and account status.

| Column | Type | Notes |
|---|---|---|
| id | BIGSERIAL PK | |
| email | TEXT UNIQUE NOT NULL | Normalized lowercase |
| password_hash | TEXT NOT NULL | Argon2id hash |
| is_active | BOOLEAN NOT NULL DEFAULT TRUE | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | UTC |
| updated_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | UTC |

Index: `idx_users_email` on `email`.

### profiles
Stores customizable user information, separate from auth identity.

| Column | Type | Notes |
|---|---|---|
| user_id | BIGINT PK FK → users(id) ON DELETE CASCADE | |
| full_name | TEXT NOT NULL | |
| phone | TEXT | |
| extra | JSONB NOT NULL DEFAULT '{}' | Project-specific fields |
| updated_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |

### auth_sessions
Stores active and revoked authentication sessions.

| Column | Type | Notes |
|---|---|---|
| id | UUID PK DEFAULT gen_random_uuid() | |
| user_id | BIGINT NOT NULL FK → users(id) ON DELETE CASCADE | |
| refresh_token_hash | TEXT NOT NULL | SHA-256 of refresh token |
| token_family_id | UUID NOT NULL | For reuse detection |
| device_name | TEXT | |
| ip_address | INET | |
| user_agent | TEXT | |
| expires_at | TIMESTAMPTZ NOT NULL | |
| revoked_at | TIMESTAMPTZ | NULL if active |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |
| last_used_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |

Indexes: `user_id`, `refresh_token_hash`, `token_family_id`, `expires_at`.

### roles
Stores default and project-specific roles.

| Column | Type | Notes |
|---|---|---|
| id | BIGSERIAL PK | |
| name | TEXT UNIQUE NOT NULL | |
| description | TEXT | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |

Seed: `user` role inserted via migration 000008.

### user_roles
Associates users with roles.

| Column | Type | Notes |
|---|---|---|
| user_id | BIGINT NOT NULL FK → users(id) ON DELETE CASCADE | |
| role_id | BIGINT NOT NULL FK → roles(id) ON DELETE CASCADE | |
| assigned_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |

PK: `(user_id, role_id)`. Index: `role_id`.

### login_attempts
Tracks failed and successful login attempts for throttling.

| Column | Type | Notes |
|---|---|---|
| id | BIGSERIAL PK | |
| identifier | TEXT NOT NULL | Email or username |
| ip_address | INET | |
| attempted_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |
| success | BOOLEAN NOT NULL DEFAULT FALSE | |

Indexes: `(identifier, attempted_at DESC)`, `ip_address`.

### audit_logs
Stores security-related events.

| Column | Type | Notes |
|---|---|---|
| id | BIGSERIAL PK | |
| user_id | BIGINT FK → users(id) ON DELETE SET NULL | |
| event_type | TEXT NOT NULL | e.g. `login`, `password_change` |
| ip_address | INET | |
| user_agent | TEXT | |
| metadata | JSONB NOT NULL DEFAULT '{}' | |
| created_at | TIMESTAMPTZ NOT NULL DEFAULT NOW() | |

Indexes: `user_id`, `event_type`, `created_at DESC`.