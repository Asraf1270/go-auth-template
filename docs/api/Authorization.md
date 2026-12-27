# Authorization

Authorization is a core module that decides what an authenticated user may
access. This milestone ships the **simple default model**: every user has the
`user` role, and endpoints can require specific roles.

## Model

- Every registered user is assigned the `user` role by default.
- Roles are stored in `roles` and assigned via `user_roles`.
- The access token embeds the user's primary role (`role` claim).
- The `WithPrincipal` middleware loads the caller's full role set from the
  database and merges it with the token role.

## Configuration

```env
AUTH_DEFAULT_ROLE=user
AUTHORIZATION_ENABLED=true
RBAC_ENABLED=false
AUTH_DEFAULT_ROLE — role assigned at registration.

AUTHORIZATION_ENABLED — when false, the authorization repository is not
queried; authorization falls back to the role in the access token only.

Middleware
Three middlewares are available (in internal/middleware/authorization.go):

Middleware	Purpose
WithPrincipal(fetchRoles)	Builds the authenticated principal from JWT claims + DB roles. Place after Authenticate.
RequireRole(names...)	Allows only callers whose role set contains at least one listed role.
RequireAuthenticated()	Allows only callers with a principal present (any authenticated user).
Ownership
Handlers that operate on a specific resource must check ownership explicitly:

go
if !middleware.CheckOwnership(principal, resource.OwnerID) {
    response.Error(w, http.StatusForbidden, "Forbidden.")
    return
}
Rules:

Never trust role or owner IDs sent by the client.

Always verify ownership on the backend.

Return 404 (not 403) for ids that exist but belong to another user, so the
caller cannot enumerate resources.

Default behavior
Caller	Access
Anonymous	public endpoints only
Authenticated user	own profile, own sessions, own password
Authenticated admin (when assigned)	extended access if endpoints require it
Authenticated with other role	as configured by endpoint
No endpoint currently requires admin; when a project adds admin features it
should use RequireRole("admin") in a route group.


## Requiring verified accounts

Verification is independent of authorization. If a feature should require a
verified email (or phone), enforce it per endpoint using the verification
service:

```go
verified, err := verificationSvc.IsVerified(ctx, userID, verification.ChannelEmail)
if err != nil {
    // 500
    return
}
if !verified {
    response.Error(w, http.StatusForbidden, "Email verification required.")
    return
}