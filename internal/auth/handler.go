package auth

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"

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

// Register handles POST /api/v1/auth/register.
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	res, err := h.service.Register(r.Context(), req)
	if err != nil {
		h.writeRegisterError(w, err)
		return
	}
	response.Created(w, "User registered successfully.", res)
}

// Login handles POST /api/v1/auth/login.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	info := ClientInfo{
		DeviceName: optionalHeader(r, "X-Device-Name"),
		IPAddress:  optionalIP(r),
		UserAgent:  optionalHeader(r, "User-Agent"),
	}

	res, err := h.service.Login(r.Context(), req, info)
	if err != nil {
		h.writeLoginError(w, err)
		return
	}
	response.OK(w, "Login successful.", res)
}

// Refresh handles POST /api/v1/auth/refresh.
func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req RefreshRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	info := ClientInfo{
		DeviceName: optionalHeader(r, "X-Device-Name"),
		IPAddress:  optionalIP(r),
		UserAgent:  optionalHeader(r, "User-Agent"),
	}

	res, err := h.service.Refresh(r.Context(), req, info)
	if err != nil {
		h.writeRefreshError(w, err)
		return
	}
	response.OK(w, "Tokens refreshed.", res)
}

// Logout handles POST /api/v1/auth/logout.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req LogoutRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := h.service.Logout(r.Context(), req); err != nil {
		var ve *ValidationError
		if errors.As(err, &ve) {
			response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
			return
		}
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "Logged out.", nil)
}

// Me handles GET /api/v1/auth/me. Requires Authenticate middleware.
func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}

	u, err := h.service.GetMe(r.Context(), claims.UserID)
	if err != nil {
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	if u == nil {
		response.Error(w, http.StatusNotFound, "User not found.")
		return
	}
	response.OK(w, "OK.", u)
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
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}

func (h *Handler) writeLoginError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", toFieldErrors(ve)...)
		return
	}
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		response.Error(w, http.StatusUnauthorized, "Invalid email or password.")
	case errors.Is(err, ErrAccountInactive):
		response.Error(w, http.StatusForbidden, "Account is not active.")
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
	// Prefer the RealIP-middleware value if present; otherwise parse RemoteAddr.
	// chi's RealIP sets r.RemoteAddr to the forwarded client IP without a port.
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
