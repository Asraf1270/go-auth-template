package totp

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/go-playground/validator/v10"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/response"
	"github.com/Asraf1270/go-auth-template/internal/security"
)

type Handler struct {
	svc      *Service
	authRepo *auth.Repository
}

func NewHandler(svc *Service, authRepo *auth.Repository) *Handler {
	return &Handler{svc: svc, authRepo: authRepo}
}

// Enroll handles POST /api/v1/totp/enroll (Bearer).
func (h *Handler) Enroll(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	res, err := h.svc.Enroll(r.Context(), claims.UserID, claims.Email)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "TOTP enrollment started. Scan the QR code and verify.", res)
}

// VerifyEnrollment handles POST /api/v1/totp/verify-enrollment (Bearer).
func (h *Handler) VerifyEnrollment(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	var req VerifyEnrollmentRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := h.svc.VerifyEnrollment(r.Context(), claims.UserID, req); err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "TOTP enabled.", nil)
}

// Disable handles POST /api/v1/totp/disable (Bearer).
func (h *Handler) Disable(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	var req DisableRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// Load user to get password hash for verification
	user, err := h.authRepo.GetByID(r.Context(), claims.UserID)
	if err != nil || user == nil {
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	// Verify password here (service doesn't have access to security package)
	ok, err = security.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !ok {
		response.Error(w, http.StatusUnauthorized, "Current password is incorrect.")
		return
	}

	if err := h.svc.Disable(r.Context(), claims.UserID, user.PasswordHash, req); err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "TOTP disabled.", nil)
}

// RegenerateBackupCodes handles POST /api/v1/totp/backup-codes/regenerate (Bearer).
func (h *Handler) RegenerateBackupCodes(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	var req struct {
		Password string `json:"password" validate:"required"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	user, err := h.authRepo.GetByID(r.Context(), claims.UserID)
	if err != nil || user == nil {
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	ok, err = security.VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !ok {
		response.Error(w, http.StatusUnauthorized, "Current password is incorrect.")
		return
	}

	codes, err := h.svc.RegenerateBackupCodes(r.Context(), claims.UserID, user.PasswordHash, req.Password)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "Backup codes regenerated. Save them now.", map[string]any{"backup_codes": codes})
}

// Status handles GET /api/v1/totp/status (Bearer).
func (h *Handler) Status(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	st, err := h.svc.Status(r.Context(), claims.UserID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "OK.", st)
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		var vErrs validator.ValidationErrors
		var fieldErrs []response.FieldError
		if errors.As(ve.Err, &vErrs) {
			for _, fe := range vErrs {
				fieldErrs = append(fieldErrs, response.FieldError{
					Field:   fe.Field(),
					Message: fe.Error(),
				})
			}
		}
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", fieldErrs...)
		return
	}
	switch {
	case errors.Is(err, ErrEnrollmentNotStarted):
		response.Error(w, http.StatusConflict, "Enrollment not started. Call /totp/enroll first.")
	case errors.Is(err, ErrAlreadyEnabled):
		response.Error(w, http.StatusConflict, "TOTP is already enabled.")
	case errors.Is(err, ErrNotEnabled):
		response.Error(w, http.StatusConflict, "TOTP is not enabled.")
	case errors.Is(err, ErrInvalidCode):
		response.Error(w, http.StatusUnauthorized, "Invalid TOTP code.")
	case errors.Is(err, ErrCodeReused):
		response.Error(w, http.StatusUnauthorized, "TOTP code already used. Wait for the next code.")
	case errors.Is(err, ErrInvalidBackupCode), errors.Is(err, ErrBackupCodeUsed):
		response.Error(w, http.StatusUnauthorized, "Invalid backup code.")
	case errors.Is(err, ErrInvalidPassword):
		response.Error(w, http.StatusUnauthorized, "Current password is incorrect.")
	default:
		log.Printf("totp error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		response.Error(w, http.StatusBadRequest, "Invalid request body.")
		return false
	}
	return true
}
