package totp

// EnrollResponse is returned by POST /api/v1/totp/enroll.
type EnrollResponse struct {
	Secret      string   `json:"secret"`       // base32 secret (show once)
	QRCodeURL   string   `json:"qr_code_url"`  // otpauth:// URI
	BackupCodes []string `json:"backup_codes"` // show once
}

// VerifyEnrollmentRequest confirms enrollment.
type VerifyEnrollmentRequest struct {
	Code string `json:"code" validate:"required,len=6"`
}

// DisableRequest disables TOTP.
type DisableRequest struct {
	Password string `json:"password" validate:"required"`
	Code     string `json:"code" validate:"required"`
}

// StatusResponse is returned by GET /api/v1/totp/status.
type StatusResponse struct {
	Enabled     bool `json:"enabled"`
	BackupCodes int  `json:"backup_codes_remaining"`
}

// LoginTOTPCode is used by the auth login flow (not a standalone endpoint).
type LoginTOTPCode struct {
	Code string `json:"totp_code"`
}
