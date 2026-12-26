package profile

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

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

// Get handles GET /api/v1/profile.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	// Ownership: user can only read own profile (the query uses claims.UserID).
	// No path id → no cross-user access possible.
	prof, err := h.service.Get(r.Context(), claims.UserID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "OK.", prof)
}

// Update handles PATCH /api/v1/profile.
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}

	var req UpdateProfileRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		response.Error(w, http.StatusBadRequest, "Invalid request body.")
		return
	}

	prof, err := h.service.Update(r.Context(), claims.UserID, req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "Profile updated.", prof)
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
	case errors.Is(err, ErrProfileNotFound):
		response.Error(w, http.StatusNotFound, "Profile not found.")
	case errors.Is(err, ErrEmptyUpdate):
		response.Error(w, http.StatusUnprocessableEntity, "At least one field is required.")
	case errors.Is(err, ErrInvalidExtraKey):
		response.Error(w, http.StatusUnprocessableEntity, "Invalid extra key.")
	default:
		log.Printf("profile error: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
	}
}
