DROP INDEX IF EXISTS idx_users_status;
ALTER TABLE users
    DROP COLUMN IF EXISTS password_changed_at,
    DROP COLUMN IF EXISTS status;