package authorization

import "testing"

func TestPrincipal_HasRole(t *testing.T) {
	p := &Principal{
		UserID: 1,
		Email:  "u@example.com",
		Roles:  map[string]bool{"user": true},
	}
	if !p.HasRole("user") {
		t.Fatal("expected user role")
	}
	if p.HasRole("admin") {
		t.Fatal("did not expect admin role")
	}
}

func TestPrincipal_HasAnyRole(t *testing.T) {
	p := &Principal{Roles: map[string]bool{"user": true, "moderator": true}}
	if !p.HasAnyRole("admin", "moderator") {
		t.Fatal("expected match on moderator")
	}
	if p.HasAnyRole("admin", "super_admin") {
		t.Fatal("did not expect match")
	}
}

func TestPrincipal_NilSafe(t *testing.T) {
	var p *Principal
	if p.HasRole("user") {
		t.Fatal("nil principal must not have roles")
	}
	if p.HasAnyRole("user") {
		t.Fatal("nil principal must not have roles")
	}
}
