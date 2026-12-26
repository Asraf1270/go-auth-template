package integration

import (
	"context"
	"testing"

	"github.com/Asraf1270/go-auth-template/internal/auth"
	"github.com/Asraf1270/go-auth-template/internal/profile"
)

func TestProfile_GetOwn(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	profSvc := profile.NewService(profile.NewRepository(db.DB))

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Prof User"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	got, err := profSvc.Get(ctx, reg.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.FullName != "Prof User" {
		t.Fatalf("full_name = %q, want Prof User", got.FullName)
	}
	if got.Extra == nil {
		t.Fatal("extra should default to empty map, not nil")
	}
}

func TestProfile_UpdatePartial(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	profSvc := profile.NewService(profile.NewRepository(db.DB))

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Original"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Update only phone
	newPhone := "+8801700000000"
	updated, err := profSvc.Update(ctx, reg.ID, profile.UpdateProfileRequest{
		Phone: &newPhone,
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.FullName != "Original" {
		t.Fatalf("full_name should be unchanged, got %q", updated.FullName)
	}
	if updated.Phone == nil || *updated.Phone != newPhone {
		t.Fatalf("phone should be %q", newPhone)
	}
}

func TestProfile_UpdateExtra(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	profSvc := profile.NewService(profile.NewRepository(db.DB))

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Extra"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	extra := map[string]any{"student_id": "2024001", "department": "Math"}
	updated, err := profSvc.Update(ctx, reg.ID, profile.UpdateProfileRequest{Extra: &extra})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Extra["student_id"] != "2024001" {
		t.Fatalf("extra.student_id = %v", updated.Extra["student_id"])
	}

	got, err := profSvc.Get(ctx, reg.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Extra["department"] != "Math" {
		t.Fatalf("extra.department = %v", got.Extra["department"])
	}
}

func TestProfile_UpdateEmptyRejected(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	profSvc := profile.NewService(profile.NewRepository(db.DB))

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	})

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Empty"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	_, err = profSvc.Update(ctx, reg.ID, profile.UpdateProfileRequest{})
	if err == nil {
		t.Fatal("expected error for empty update")
	}
	if !IsErr(err, profile.ErrEmptyUpdate) {
		t.Fatalf("expected ErrEmptyUpdate, got %v", err)
	}
}

func TestProfile_UpdateOnlyFullName(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := newTestService(t, db)
	profSvc := profile.NewService(profile.NewRepository(db.DB))

	email := uniqueEmail(t.Name())
	_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE email = $1`, email) })

	reg, err := svc.Register(ctx, auth.RegisterRequest{
		Email:    email,
		Password: "StrongPassword123",
		Profile:  auth.RegisterProfileRequest{FullName: "Before"},
	}, auth.ClientInfo{})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// First set phone
	phone := "+8801700000000"
	if _, err := profSvc.Update(ctx, reg.ID, profile.UpdateProfileRequest{Phone: &phone}); err != nil {
		t.Fatalf("set phone: %v", err)
	}

	// Then update only full_name; phone must remain
	newName := "After"
	got, err := profSvc.Update(ctx, reg.ID, profile.UpdateProfileRequest{FullName: &newName})
	if err != nil {
		t.Fatalf("update name: %v", err)
	}
	if got.FullName != "After" {
		t.Fatalf("full_name = %q", got.FullName)
	}
	if got.Phone == nil || *got.Phone != phone {
		t.Fatalf("phone should stay %q, got %v", phone, got.Phone)
	}
}
