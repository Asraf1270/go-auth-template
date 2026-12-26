package auth

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-playground/validator/v10"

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
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)) // 1 MiB
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "Invalid request body.")
		return
	}

	res, err := h.service.Register(r.Context(), req)
	if err != nil {
		h.writeRegisterError(w, err)
		return
	}

	response.Created(w, "User registered successfully.", res)
}

func (h *Handler) writeRegisterError(w http.ResponseWriter, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		fieldErrs := toFieldErrors(ve)
		response.Error(w, http.StatusUnprocessableEntity, "Validation failed.", fieldErrs...)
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
