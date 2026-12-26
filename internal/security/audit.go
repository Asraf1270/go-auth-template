package security

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// AuditLogger writes security-related events to audit_logs.
type AuditLogger struct {
	db *sql.DB
}

func NewAuditLogger(db *sql.DB) *AuditLogger {
	return &AuditLogger{db: db}
}

// Event names (stable strings; document any new ones in docs/security/SecurityPolicy.md).
const (
	EventRegister        = "register"
	EventLoginSuccess    = "login_success"
	EventLoginFailed     = "login_failed"
	EventLoginThrottled  = "login_throttled"
	EventLogout          = "logout"
	EventPasswordChanged = "password_changed"
	EventAccountSuspend  = "account_suspend"
	EventAccountDisable  = "account_disable"
	EventAccountActivate = "account_activate"
	EventSessionRevoked  = "session_revoked"
	EventTokenReuse      = "token_reuse_detected"
)

// Log writes an audit row. userID may be 0 for events not tied to a user
// (e.g. failed login for an unknown email).
func (a *AuditLogger) Log(
	ctx context.Context,
	userID int64,
	eventType string,
	ipAddress *string,
	userAgent *string,
	metadata map[string]any,
) error {
	var userIDArg any
	if userID > 0 {
		userIDArg = userID
	}
	meta := metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}

	_, err = a.db.ExecContext(ctx, `
		INSERT INTO audit_logs (user_id, event_type, ip_address, user_agent, metadata)
		VALUES ($1, $2, $3, $4, $5::jsonb)
	`, userIDArg, eventType, ipAddress, userAgent, string(metaBytes))
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}
