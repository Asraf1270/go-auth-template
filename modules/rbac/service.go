package rbac

import (
	"context"

	"github.com/go-playground/validator/v10"
)

type Service struct {
	repo     *Repository
	validate *validator.Validate
}

func NewService(repo *Repository) *Service {
	return &Service{repo: repo, validate: validator.New()}
}

func (s *Service) ListPermissions(ctx context.Context) ([]Permission, error) {
	return s.repo.ListPermissions(ctx)
}

func (s *Service) CreatePermission(ctx context.Context, req CreatePermissionRequest) (*Permission, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, &ValidationError{Err: err}
	}
	return s.repo.CreatePermission(ctx, req.Name, req.Description)
}

func (s *Service) ListRolePermissions(ctx context.Context, roleName string) ([]string, error) {
	return s.repo.ListRolePermissions(ctx, roleName)
}

func (s *Service) GrantPermissionsToRole(ctx context.Context, roleName string, req GrantPermissionRequest) error {
	if err := s.validate.Struct(req); err != nil {
		return &ValidationError{Err: err}
	}
	return s.repo.GrantPermissionsToRole(ctx, roleName, req.Permissions)
}

func (s *Service) RevokePermissionFromRole(ctx context.Context, roleName, permissionName string) error {
	return s.repo.RevokePermissionFromRole(ctx, roleName, permissionName)
}

func (s *Service) EffectivePermissions(ctx context.Context, userID int64) ([]string, error) {
	return s.repo.EffectivePermissions(ctx, userID)
}

func (s *Service) UserHasPermission(ctx context.Context, userID int64, permission string) (bool, error) {
	return s.repo.UserHasPermission(ctx, userID, permission)
}

// ValidationError wraps validator errors.
type ValidationError struct {
	Err error
}

func (e *ValidationError) Error() string { return e.Err.Error() }
func (e *ValidationError) Unwrap() error { return e.Err }
