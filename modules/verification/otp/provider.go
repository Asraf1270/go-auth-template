package otp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"

	"github.com/Asraf1270/go-auth-template/modules/verification"
)

// SMSSender is the transport abstraction for OTP delivery.
type SMSSender interface {
	SendOTP(ctx context.Context, phone, code string) error
}

// LogSMSSender logs the OTP (dev only). Never use in production.
type LogSMSSender struct {
	logf func(format string, args ...any)
}

func NewLogSMSSender(logf func(string, ...any)) *LogSMSSender {
	return &LogSMSSender{logf: logf}
}

func (s *LogSMSSender) SendOTP(_ context.Context, phone, code string) error {
	s.logf("sms(dev): would send OTP to %s code=%s", maskPhone(phone), code)
	return nil
}

// Provider implements phone OTP verification.
type Provider struct {
	repo        *verification.Repository
	sms         SMSSender
	users       UserLookup
	ttl         time.Duration
	maxAttempts int
	codeLength  int
}

// UserLookup is the minimal interface the provider needs from the auth/profile module.
type UserLookup interface {
	PhoneFor(ctx context.Context, userID int64) (string, error)
}

func NewProvider(
	repo *verification.Repository,
	sms SMSSender,
	users UserLookup,
	ttl time.Duration,
	maxAttempts int,
	codeLength int,
) *Provider {
	if codeLength <= 0 {
		codeLength = 6
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	return &Provider{
		repo:        repo,
		sms:         sms,
		users:       users,
		ttl:         ttl,
		maxAttempts: maxAttempts,
		codeLength:  codeLength,
	}
}

func (p *Provider) Channel() verification.Channel { return verification.ChannelPhone }
func (p *Provider) Method() string                { return "sms_otp" }

const purposePhoneVerify = "phone_verify"

func (p *Provider) Send(ctx context.Context, userID int64) (*verification.SendResult, error) {
	phone, err := p.users.PhoneFor(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("lookup phone: %w", err)
	}
	if phone == "" {
		return nil, verification.ErrMissingSubject
	}

	code, err := randomDigits(p.codeLength)
	if err != nil {
		return nil, fmt.Errorf("generate code: %w", err)
	}
	hash := hashOTP(code)
	expiresAt := time.Now().UTC().Add(p.ttl)
	if err := p.repo.CreateOTP(ctx, userID, phone, purposePhoneVerify, hash, p.maxAttempts, expiresAt); err != nil {
		return nil, err
	}

	if err := p.sms.SendOTP(ctx, phone, code); err != nil {
		return nil, fmt.Errorf("send sms: %w", err)
	}

	return &verification.SendResult{
		SentTo:    maskPhone(phone),
		ExpiresAt: expiresAt.Format(time.RFC3339),
		Method:    p.Method(),
	}, nil
}

func (p *Provider) Verify(ctx context.Context, input verification.VerifyInput) error {
	if input.Code == "" {
		return verification.ErrInvalidOTP
	}
	phone, err := p.repo.ConsumeOTP(ctx, input.UserID, purposePhoneVerify, hashOTP(input.Code))
	if err != nil {
		return err
	}
	return p.repo.UpsertVerified(ctx, input.UserID, verification.ChannelPhone, phone, p.Method())
}

func randomDigits(n int) (string, error) {
	const digits = "0123456789"
	out := make([]byte, n)
	max := big.NewInt(int64(len(digits)))
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = digits[v.Int64()]
	}
	return string(out), nil
}

func hashOTP(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func maskPhone(phone string) string {
	if len(phone) <= 4 {
		return "****"
	}
	return "****" + phone[len(phone)-4:]
}
