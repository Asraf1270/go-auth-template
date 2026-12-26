package integration

import (
	"context"
	"os"
	"testing"

	"github.com/Asraf1270/go-auth-template/internal/database"
)

// TestMain clears login_attempts before the suite runs so that repeated runs
// don't interfere via stale throttle counters.
func TestMain(m *testing.M) {
	if dsn := os.Getenv("TEST_DSN"); dsn != "" {
		if db, err := database.Connect(context.Background(), dsn); err == nil {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM login_attempts`)
			_ = db.Close()
		}
	}
	os.Exit(m.Run())
}
