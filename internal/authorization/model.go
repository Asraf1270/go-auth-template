package authorization

// Role represents a named role assignment.
type Role struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Principal is the authenticated caller's identity + roles.
// Constructed per request from JWT claims (and DB, if needed).
type Principal struct {
	UserID int64
	Email  string
	Roles  map[string]bool // set-style membership test
}

// HasRole reports whether the principal has the given role.
func (p *Principal) HasRole(name string) bool {
	if p == nil {
		return false
	}
	return p.Roles[name]
}

// HasAnyRole reports whether the principal has at least one of the roles.
func (p *Principal) HasAnyRole(names ...string) bool {
	if p == nil {
		return false
	}
	for _, n := range names {
		if p.Roles[n] {
			return true
		}
	}
	return false
}
