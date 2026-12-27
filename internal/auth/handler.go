package auth

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/response"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := h.service.Register(r.Context(), req, clientInfo(r))
	if err != nil {
		h.writeRegisterError(w, err)
		return
	}
	response.Created(w, "User registered successfully.", res)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := h.service.Login(r.Context(), req, clientInfo(r))
	if err != nil {
		h.writeLoginError(w, r, err)
		return
	}
	response.OK(w, "Login successful.", res)
}

func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req RefreshRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := h.service.Refresh(r.Context(), req, clientInfo(r))
	if err != nil {
		h.writeRefreshError(w, err)
		return
	}
	response.OK(w, "Tokens refreshed.", res)
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req LogoutRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := h.service.Logout(r.Context(), req, clientInfo(r)); err != nil {
		var ve *ValidationError
		if errors.As(err, &ve) {
			response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
			return
		}
		log.Printf("logout error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "Logged out.", nil)
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	u, err := h.service.GetMe(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("me error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	if u == nil {
		response.Error(w, http.StatusNotFound, "User not found.")
		return
	}
	response.OK(w, "OK.", u)
}

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	var req ChangePasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := h.service.ChangePassword(r.Context(), claims.UserID, req, clientInfo(r)); err != nil {
		h.writeChangePasswordError(w, err)
		return
	}
	response.OK(w, "Password changed. Please sign in again.", nil)
}

// LogoutAll handles POST /api/v1/auth/logout-all.
func (h *Handler) LogoutAll(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	if err := h.service.LogoutAll(r.Context(), claims.UserID, clientInfo(r)); err != nil {
		log.Printf("logout-all error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "All sessions revoked.", nil)
}

// ListSessions handles GET /api/v1/auth/sessions.
func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	list, err := h.service.ListSessions(r.Context(), claims.UserID, claims.SessionID)
	if err != nil {
		log.Printf("list sessions error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "OK.", list)
}

// RevokeSession handles DELETE /api/v1/auth/sessions/{id}.
func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	sessionID := chi.URLParam(r, "id")
	if sessionID == "" {
		response.Error(w, http.StatusBadRequest, "Missing session id.")
		return
	}
	if err := h.service.RevokeSession(r.Context(), claims.UserID, sessionID, clientInfo(r)); err != nil {
		switch {
		case errors.Is(err, ErrSessionNotFound):
			response.Error(w, http.StatusNotFound, "Session not found.")
		default:
			log.Printf("revoke session error: %v", err)
			response.Error(w, http.StatusInternalServerError, "Internal server error.")
		}
		return
	}
	response.OK(w, "Session revoked.", nil)
}

// --- helpers ---

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		response.Error(w, http.StatusBadRequest, "Invalid request body.")
		return false
	}
	return true
}

func clientInfo(r *http.Request) ClientInfo {
	return ClientInfo{
		DeviceName: optionalHeader(r, "X-Device-Name"),
		IPAddress:  optionalIP(r),
		UserAgent:  optionalHeader(r, "User-Agent"),
	}
}

func (h *Handler) writeRegisterError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
		return
	}
	switch {
	case errors.Is(err, ErrEmailAlreadyExists):
		response.Error(w, http.StatusConflict, "Email is already registered.")
	case errors.Is(err, ErrInvalidEmail):
		response.Error(w, http.StatusUnprocessableEntity, "Invalid email address.")
	case errors.Is(err, ErrWeakPassword):
		response.Error(w, http.StatusUnprocessableEntity, "Password does not meet requirements.")
	default:
		log.Printf("register error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func (h *Handler) writeLoginError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
		return
	}
	var tooMany *TooManyAttemptsError
	if errors.As(err, &tooMany) {
		secs := int(tooMany.RetryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		response.Error(w, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
		return
	}
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		response.Error(w, http.StatusUnauthorized, "Invalid email or password.")
	case errors.Is(err, ErrAccountInactive):
		response.Error(w, http.StatusForbidden, "Account is not active.")
	case errors.Is(err, ErrTOTPRequired):
		response.Error(w, http.StatusUnauthorized, "TOTP code required.")
	case errors.Is(err, ErrInvalidTOTPCode):
		response.Error(w, http.StatusUnauthorized, "Invalid TOTP code.")
	case errors.Is(err, ErrTOTPCodeReused):
		response.Error(w, http.StatusUnauthorized, "TOTP code already used. Wait for the next code.")
	default:
		log.Printf("login error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func (h *Handler) writeRefreshError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
		return
	}
	switch {
	case errors.Is(err, ErrTokenReuse):
		response.Error(w, http.StatusUnauthorized, "Refresh token reuse detected. Please sign in again.")
	case errors.Is(err, ErrInvalidToken):
		response.Error(w, http.StatusUnauthorized, "Invalid or expired refresh token.")
	case errors.Is(err, ErrAccountInactive):
		response.Error(w, http.StatusForbidden, "Account is not active.")
	default:
		log.Printf("refresh error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func (h *Handler) writeChangePasswordError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
		return
	}
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		response.Error(w, http.StatusUnauthorized, "Current password is incorrect.")
	case errors.Is(err, ErrWeakPassword):
		response.Error(w, http.StatusUnprocessableEntity, "Password does not meet requirements.")
	case errors.Is(err, ErrPasswordUnchanged):
		response.Error(w, http.StatusUnprocessableEntity, "New password must differ from current password.")
	case errors.Is(err, ErrAccountInactive):
		response.Error(w, http.StatusForbidden, "Account is not active.")
	case errors.Is(err, ErrUserNotFound):
		response.Error(w, http.StatusNotFound, "User not found.")
	default:
		log.Printf("change-password error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func toFieldErrors(ve *ValidationError) []response.FieldError {
	var out []response.FieldError
	var vErrs validator.ValidationErrors
	if errors.As(ve.Err, &vErrs) {
		for _, fe := range vErrs {
			out = append(out, response.FieldError{
				Field:   fe.Field(),
				Message: fe.Error(),
			})
		}
	}
	return out
}

func optionalHeader(r *http.Request, name string) *string {
	v := strings.TrimSpace(r.Header.Get(name))
	if v == "" {
		return nil
	}
	return &v
}

func optionalIP(r *http.Request) *string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	return &host
}
