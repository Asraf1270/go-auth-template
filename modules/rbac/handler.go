package rbac

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"

	appmw "github.com/Asraf1270/go-auth-template/internal/middleware"
	"github.com/Asraf1270/go-auth-template/internal/response"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) ListPermissions(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.ListPermissions(r.Context())
	if err != nil {
		log.Printf("rbac list permissions: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "OK.", list)
}

func (h *Handler) CreatePermission(w http.ResponseWriter, r *http.Request) {
	var req CreatePermissionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	p, err := h.svc.CreatePermission(r.Context(), req)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.Created(w, "Permission created.", p)
}

func (h *Handler) ListRolePermissions(w http.ResponseWriter, r *http.Request) {
	roleName := chi.URLParam(r, "role")
	list, err := h.svc.ListRolePermissions(r.Context(), roleName)
	if err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "OK.", map[string]any{"role": roleName, "permissions": list})
}

func (h *Handler) GrantPermissionsToRole(w http.ResponseWriter, r *http.Request) {
	roleName := chi.URLParam(r, "role")
	var req GrantPermissionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := h.svc.GrantPermissionsToRole(r.Context(), roleName, req); err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "Permissions granted.", nil)
}

func (h *Handler) RevokePermissionFromRole(w http.ResponseWriter, r *http.Request) {
	roleName := chi.URLParam(r, "role")
	permName := chi.URLParam(r, "permission")
	if err := h.svc.RevokePermissionFromRole(r.Context(), roleName, permName); err != nil {
		h.writeError(w, err)
		return
	}
	response.OK(w, "Permission revoked.", nil)
}

func (h *Handler) EffectivePermissions(w http.ResponseWriter, r *http.Request) {
	claims, ok := appmw.ClaimsFromContext(r.Context())
	if !ok {
		response.Error(w, http.StatusUnauthorized, "Unauthorized.")
		return
	}
	perms, err := h.svc.EffectivePermissions(r.Context(), claims.UserID)
	if err != nil {
		log.Printf("rbac effective permissions: %v", err)
		response.Error(w, http.StatusInternalServerError, "Internal server error.")
		return
	}
	response.OK(w, "OK.", EffectivePermissionsResponse{Permissions: perms})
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
	case errors.Is(err, ErrRoleNotFound):
		response.Error(w, http.StatusNotFound, "Role not found.")
	case errors.Is(err, ErrPermissionNotFound):
		response.Error(w, http.StatusNotFound, "Permission not found.")
	case errors.Is(err, ErrPermissionExists):
		response.Error(w, http.StatusConflict, "Permission already exists.")
	default:
		log.Printf("rbac error: %v", err)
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
