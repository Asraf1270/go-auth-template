package verification

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/response"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Send handles POST /api/v1/verification/{channel}/send (Bearer).
// The channel path segment is informational; the active provider decides.
func (h *Handler) Send(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	res, err := h.svc.Send(r.Context(), claims.UserID)
	if err != nil {
		h.writeSendError(w, err)
		return
	}
	response.OK(w, "Verification sent.", res)
}

// Verify handles POST /api/v1/verification/{channel}/verify.
// For email: no auth, body has {"token": "..."}.
// For OTP: auth required, body has {"code": "..."}.
func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	if h.svc.Provider() == nil {
		response.Error(w, http.StatusNotFound, "Verification is not configured.")
		return
	}

	var in VerifyInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		response.Error(w, http.StatusBadRequest, "Invalid request body.")
		return
	}

	// For OTP, userID comes from the access token. For email, token is enough.
	if h.svc.Provider().Channel() == ChannelPhone {
		claims, ok := appmw.ClaimsFromContext(r.Context())
		if !ok {
			response.Error(w, http.StatusUnauthorized, "Unauthorized.")
			return
		}
		in.UserID = claims.UserID
	}

	if err := h.svc.Verify(r.Context(), in); err != nil {
		h.writeVerifyError(w, err)
		return
	}
	response.OK(w, "Verification complete.", nil)
}

// Status handles GET /api/v1/verification/status (Bearer).
func (h *Handler) Status(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	st, err := h.svc.Status(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("verification status error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "OK.", st)
}

func (h *Handler) writeSendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotConfigured):
		response.Error(w, http.StatusNotFound, "Verification is not configured.")
	case errors.Is(err, ErrMissingSubject):
		response.Error(w, http.StatusUnprocessableEntity, "Missing destination (email or phone).")
	default:
		log.Printf("verification send error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func (h *Handler) writeVerifyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidToken):
		response.Error(w, http.StatusUnauthorized, "Invalid or expired token.")
	case errors.Is(err, ErrTokenAlreadyUsed):
		response.Error(w, http.StatusConflict, "Token has already been used.")
	case errors.Is(err, ErrInvalidOTP):
		response.Error(w, http.StatusUnauthorized, "Invalid code.")
	case errors.Is(err, ErrOTPExpired):
		response.Error(w, http.StatusUnauthorized, "Code has expired.")
	case errors.Is(err, ErrOTPAttemptsExceeded):
		response.Error(w, http.StatusTooManyRequests, "Too many attempts. Request a new code.")
	case errors.Is(err, ErrNotConfigured):
		response.Error(w, http.StatusNotFound, "Verification is not configured.")
	default:
		log.Printf("verification verify error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}
