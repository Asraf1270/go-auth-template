package mailer

import (
	"context"
	"fmt"
	"net/smtp"
	"strings"
)

// SMTPMailer sends mail via a plain SMTP server.
// For production, prefer an authenticated provider (SES, Postmark, Mailgun).
type SMTPMailer struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
}

func (m *SMTPMailer) Send(_ context.Context, msg Message) error {
	if m.Host == "" || m.From == "" {
		return fmt.Errorf("smtp: host and from are required")
	}
	addr := m.Host + ":" + m.Port
	var auth smtp.Auth
	if m.Username != "" {
		auth = smtp.PlainAuth("", m.Username, m.Password, m.Host)
	}

	headers := []string{
		"From: " + m.From,
		"To: " + strings.Join(msg.To, ", "),
		"Subject: " + msg.Subject,
		"MIME-Version: 1.0",
	}
	contentType := "text/plain; charset=\"UTF-8\""
	if msg.HTML != "" {
		contentType = "text/html; charset=\"UTF-8\""
	}
	headers = append(headers, "Content-Type: "+contentType)

	body := msg.Body
	if msg.HTML != "" {
		body = msg.HTML
	}

	raw := []byte(strings.Join(headers, "\r\n") + "\r\n\r\n" + body)
	return smtp.SendMail(addr, auth, m.From, msg.To, raw)
}
