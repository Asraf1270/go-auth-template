package mailer

import "context"

// Message is a single email to send.
type Message struct {
	To      []string
	Subject string
	Body    string
	HTML    string
}

// Mailer is the transport abstraction. The default implementation is a no-op
// so that verification code can call Send without checking MAIL_ENABLED.
type Mailer interface {
	Send(ctx context.Context, msg Message) error
}
