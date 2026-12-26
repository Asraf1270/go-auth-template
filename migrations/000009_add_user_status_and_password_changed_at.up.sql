ALTER TABLE users
    ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'disabled')),
    ADD COLUMN password_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Sync existing is_active to status: inactive rows become 'disabled'
UPDATE users SET status = 'disabled' WHERE is_active = FALSE;

CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);