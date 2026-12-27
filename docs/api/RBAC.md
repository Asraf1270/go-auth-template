# Advanced RBAC

Optional module. Enable with `RBAC_ENABLED=true`.

When enabled, adds **permissions** on top of the default role system:
- `permissions` table holds named capabilities (e.g. `manage_users`).
- `role_permissions` maps roles to permissions.
- Effective permissions of a user = union of permissions of all their roles.

The default `user` role and the `RequireRole` middleware from the core
authorization module continue to work unchanged.

## Endpoints

All endpoints require a Bearer access token.

### List permissions

`GET /api/v1/rbac/permissions`

Response `200`:

```json
{
  "success": true,
  "data": [
    {"id": 1, "name": "manage_rbac", "description": "..."},
    {"id": 2, "name": "manage_users"}
  ]
}
```

Create permission
POST /api/v1/rbac/permissions

Requires manage_rbac permission.

Request:

json
{"name": "manage_users", "description": "Create/update/delete users"}
Errors: 409 if name already exists.

List role permissions
GET /api/v1/rbac/roles/{role}/permissions

Response 200:

json
{"success": true, "data": {"role": "admin", "permissions": ["manage_rbac", "manage_users"]}}
Grant permissions to role
POST /api/v1/rbac/roles/{role}/permissions

Requires manage_rbac.

Request:

json
{"permissions": ["manage_users", "view_reports"]}
Idempotent: already-granted permissions are skipped. Unknown permissions return 404.

Revoke permission from role
DELETE /api/v1/rbac/roles/{role}/permissions/{permission}

Requires manage_rbac.

Effective permissions of caller
GET /api/v1/rbac/me/permissions

Response 200:

json
{"success": true, "data": {"permissions": ["manage_rbac"]}}
Middleware
rbac.RequirePermission(svc, "manage_users") allows the request only if the
caller's effective permissions include manage_users. Place after Authenticate.

go
r.With(rbac.RequirePermission(rbacSvc, "manage_users")).Delete("/users/{id}", handler)
Bootstrapping
The migration seeds the manage_rbac permission. To bootstrap the first admin:

sql
INSERT INTO roles (name) VALUES ('admin') ON CONFLICT DO NOTHING;
INSERT INTO user_roles (user_id, role_id)
  SELECT <user_id>, id FROM roles WHERE name = 'admin' ON CONFLICT DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
  SELECT r.id, p.id FROM roles r, permissions p
  WHERE r.name = 'admin' AND p.name = 'manage_rbac' ON CONFLICT DO NOTHING;
After that the admin can create permissions and grant them to roles via the API.

Security rules
Never trust client-sent permission lists. Always check on the backend.

manage_rbac should be granted to a small number of roles.

Permission checks are per-request; granting a permission takes effect on the next request (no re-login).

Effective permissions are read from the database, not from the JWT.