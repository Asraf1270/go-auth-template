package email

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"time"

	"github.com/Asraf1270/go-auth-template/internal/mailer"
	"github.com/Asraf1270/go-auth-template/modules/verification"
)

// Provider implements email-link verification.
type Provider struct {
	repo    *verification.Repository
	mailer  mailer.Mailer
	users   UserLookup
	ttl     time.Duration
	baseURL string
}

// UserLookup is the minimal interface the provider needs from the auth module.
// Implemented by an adapter in the wiring (cmd/api/main.go).
type UserLookup interface {
	EmailFor(ctx context.Context, userID int64) (string, error)
}

func NewProvider(
	repo *verification.Repository,
	mailer mailer.Mailer,
	users UserLookup,
	ttl time.Duration,
	baseURL string,
) *Provider {
	return &Provider{
		repo:    repo,
		mailer:  mailer,
		users:   users,
		ttl:     ttl,
		baseURL: baseURL,
	}
}

func (p *Provider) Channel() verification.Channel { return verification.ChannelEmail }
func (p *Provider) Method() string                { return "email_token" }

const purposeEmailVerify = "email_verify"

func (p *Provider) Send(ctx context.Context, userID int64) (*verification.SendResult, error) {
	email, err := p.users.EmailFor(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("lookup email: %w", err)
	}
	if email == "" {
		return nil, verification.ErrMissingSubject
	}

	raw, hash, err := generateToken()
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(p.ttl)
	if err := p.repo.CreateToken(ctx, userID, purposeEmailVerify, hash, expiresAt); err != nil {
		return nil, err
	}

	// Build link
	link := p.baseURL + "?token=" + url.QueryEscape(raw)
	subject := "Verify your email"
	body := fmt.Sprintf(
		"Welcome! Please verify your email address by visiting this link:\n\n%s\n\n"+
			"This link expires in %s and can only be used once.",
		link, p.ttl,
	)

	// Mailer.Send is a no-op when mail is disabled.
	if err := p.mailer.Send(ctx, mailer.Message{
		To:      []string{email},
		Subject: subject,
		Body:    body,
	}); err != nil {
		return nil, fmt.Errorf("send email: %w", err)
	}

	return &verification.SendResult{
		SentTo:    maskEmail(email),
		ExpiresAt: expiresAt.Format(time.RFC3339),
		Method:    p.Method(),
	}, nil
}

func (p *Provider) Verify(ctx context.Context, input verification.VerifyInput) error {
	if input.Token == "" {
		return verification.ErrInvalidToken
	}
	hash := hashToken(input.Token)
	userID, err := p.repo.ConsumeToken(ctx, purposeEmailVerify, hash)
	if err != nil {
		return err
	}
	email, err := p.users.EmailFor(ctx, userID)
	if err != nil {
		return fmt.Errorf("lookup email: %w", err)
	}
	return p.repo.UpsertVerified(ctx, userID, verification.ChannelEmail, email, p.Method())
}

func generateToken() (raw, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("rand: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	hash = hashToken(raw)
	return raw, hash, nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func maskEmail(email string) string {
	// Show first character + domain: a***@example.com
	for i := 0; i < len(email); i++ {
		if email[i] == '@' {
			if i == 0 {
				return "***" + email[i:]
			}
			return string(email[0]) + "***" + email[i:]
		}
	}
	return "***"
}
