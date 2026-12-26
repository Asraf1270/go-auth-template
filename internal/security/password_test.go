package security

import "testing"

func TestHashAndVerify(t *testing.T) {
	params := Argon2Params{
		Memory:      32 * 1024,
		Iterations:  2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}

	hash, err := HashPassword("StrongPassword123", params)
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if hash == "StrongPassword123" {
		t.Fatal("hash must not equal plaintext")
	}

	ok, err := VerifyPassword("StrongPassword123", hash)
	if err != nil {
		t.Fatalf("VerifyPassword error: %v", err)
	}
	if !ok {
		t.Fatal("expected password to match")
	}

	ok, err = VerifyPassword("WrongPassword", hash)
	if err != nil {
		t.Fatalf("VerifyPassword error: %v", err)
	}
	if ok {
		t.Fatal("expected wrong password to fail")
	}
}

func TestHashIsNonDeterministic(t *testing.T) {
	params := Argon2Params{
		Memory:      32 * 1024,
		Iterations:  2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}

	h1, err := HashPassword("same-password", params)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashPassword("same-password", params)
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("hashes must differ (unique salts)")
	}
}

func TestNeedsRehash(t *testing.T) {
	weak := Argon2Params{Memory: 16 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	strong := Argon2Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32}

	hash, err := HashPassword("pw", weak)
	if err != nil {
		t.Fatal(err)
	}

	needs, err := NeedsRehash(hash, strong)
	if err != nil {
		t.Fatal(err)
	}
	if !needs {
		t.Fatal("expected weak hash to need rehash")
	}

	needs, err = NeedsRehash(hash, weak)
	if err != nil {
		t.Fatal(err)
	}
	if needs {
		t.Fatal("expected same-params hash to not need rehash")
	}
}

func TestVerifyInvalidHash(t *testing.T) {
	if _, err := VerifyPassword("pw", "not-a-valid-hash"); err == nil {
		t.Fatal("expected error for invalid hash")
	}
}

func TestHashRejectsEmpty(t *testing.T) {
	_, err := HashPassword("", DefaultArgon2Params)
	if err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestVerifyRejectsMalformedHash(t *testing.T) {
	cases := []string{
		"",
		"not-a-hash",
		"$argon2id$v=19$m=65536,t=3,p=2",
		"$argon2id$v=19$m=abc,t=3,p=2$c2FsdA$a2V5",
		"$argon2id$v=99$m=65536,t=3,p=2$c2FsdA$a2V5",
		"$bcrypt$v=1$m=1,t=1,p=1$c2FsdA$a2V5",
	}
	for _, h := range cases {
		if _, err := VerifyPassword("pw", h); err == nil {
			t.Fatalf("expected error for %q", h)
		}
	}
}

func TestNeedsRehash_StrongerAndWeaker(t *testing.T) {
	weak := Argon2Params{Memory: 16 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	strong := Argon2Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32}

	hash, err := HashPassword("pw", strong)
	if err != nil {
		t.Fatal(err)
	}

	// Same params → no rehash needed
	needs, err := NeedsRehash(hash, strong)
	if err != nil {
		t.Fatal(err)
	}
	if needs {
		t.Fatal("same params should not need rehash")
	}

	// Weaker target → no rehash (downgrade not performed)
	needs, err = NeedsRehash(hash, weak)
	if err != nil {
		t.Fatal(err)
	}
	if needs {
		t.Fatal("downgrade should not trigger rehash")
	}
}
