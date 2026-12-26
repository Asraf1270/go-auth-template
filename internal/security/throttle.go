package security

import (
	"context"
	"fmt"
	"time"
)

// Throttler encapsulates the login-attempt throttling policy.
//
// Policy (progressive):
//   - < MaxAttempts failures          → allowed
//   - MaxAttempts .. MaxAttempts*2    → 1× LockoutDuration cooldown
//   - MaxAttempts*2 .. MaxAttempts*3  → 2× LockoutDuration cooldown
//   - … up to MaxMultiplier × LockoutDuration
//
// After a successful login the failures are cleared (by the caller), so the
// counter only advances while failures keep accumulating inside Window.
type Throttler struct {
	repo          *LoginAttemptRepo
	maxAttempts   int
	lockout       time.Duration
	window        time.Duration
	maxMultiplier int
}

func NewThrottler(
	repo *LoginAttemptRepo,
	maxAttempts int,
	lockout, window time.Duration,
) *Throttler {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if lockout <= 0 {
		lockout = 15 * time.Minute
	}
	if window <= 0 {
		window = 24 * time.Hour
	}
	return &Throttler{
		repo:          repo,
		maxAttempts:   maxAttempts,
		lockout:       lockout,
		window:        window,
		maxMultiplier: 4,
	}
}

// IsBlocked reports whether the identifier is currently throttled, and if so
// for how long until it can retry.
func (t *Throttler) IsBlocked(ctx context.Context, identifier string) (bool, time.Duration, error) {
	n, err := t.repo.CountRecentFailures(ctx, identifier, t.window)
	if err != nil {
		return false, 0, err
	}
	if n < t.maxAttempts {
		return false, 0, nil
	}

	// How far past the threshold are we?
	excess := n - t.maxAttempts
	multiplier := excess/t.maxAttempts + 1
	if multiplier > t.maxMultiplier {
		multiplier = t.maxMultiplier
	}

	// Approximate remaining time: the cooldown for the current tier minus the
	// time elapsed since the attempt that crossed the threshold.
	// We query the timestamp of the N-th most recent failure to compute the
	// remaining window precisely.
	var nth time.Time
	err = t.repo.db.QueryRowContext(ctx, `
		SELECT attempted_at
		FROM login_attempts
		WHERE identifier = $1 AND success = FALSE
		ORDER BY attempted_at DESC
		OFFSET $2 LIMIT 1
	`, identifier, t.maxAttempts-1).Scan(&nth)
	if err != nil {
		return false, 0, fmt.Errorf("throttle query nth: %w", err)
	}

	cooldown := time.Duration(multiplier) * t.lockout
	elapsed := time.Since(nth)
	if elapsed >= cooldown {
		return false, 0, nil
	}
	return true, cooldown - elapsed, nil
}
