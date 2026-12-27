package mailer

import (
	"context"
	"log"
)

// NoopMailer discards messages but logs metadata at debug level.
// Used when MAIL_ENABLED=false (the default).
type NoopMailer struct{}

func NewNoop() *NoopMailer { return &NoopMailer{} }

func (m *NoopMailer) Send(_ context.Context, msg Message) error {
	log.Printf("mailer(noop): would send to=%v subject=%q body_len=%d",
		msg.To, msg.Subject, len(msg.Body))
	return nil
}
