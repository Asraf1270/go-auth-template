package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Params controls the Argon2id hashing parameters.
// They are encoded into the hash string so parameters can evolve over time.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params are conservative defaults suitable for 2024+ hardware.
// Tune upward as hardware improves; old hashes remain verifiable because
// params are stored alongside each hash.
var DefaultArgon2Params = Argon2Params{
	Memory:      64 * 1024, // 64 MiB
	Iterations:  3,
	Parallelism: 2,
	SaltLength:  16,
	KeyLength:   32,
}

var (
	ErrInvalidHash         = errors.New("security: invalid password hash format")
	ErrIncompatibleVersion = errors.New("security: incompatible argon2 version")
	ErrPasswordTooShort    = errors.New("security: password too short")
)

// HashPassword hashes a plaintext password using Argon2id with a fresh random salt.
// The returned string has the format:
//
//	$argon2id$v=19$m=65536,t=3,p=2$<base64-salt>$<base64-key>
func HashPassword(password string, params Argon2Params) (string, error) {
	if password == "" {
		return "", ErrPasswordTooShort
	}

	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey(
		[]byte(password),
		salt,
		params.Iterations,
		params.Memory,
		params.Parallelism,
		params.KeyLength,
	)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(key)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.Memory,
		params.Iterations,
		params.Parallelism,
		b64Salt,
		b64Key,
	), nil
}

// VerifyPassword checks a plaintext password against an encoded Argon2id hash.
// Returns true on match, false otherwise. Uses constant-time comparison.
func VerifyPassword(password, encodedHash string) (bool, error) {
	params, salt, key, err := decodeHash(encodedHash)
	if err != nil {
		return false, err
	}

	otherKey := argon2.IDKey(
		[]byte(password),
		salt,
		params.Iterations,
		params.Memory,
		params.Parallelism,
		uint32(len(key)),
	)

	if len(otherKey) != len(key) {
		return false, nil
	}

	return subtle.ConstantTimeCompare(key, otherKey) == 1, nil
}

// NeedsRehash reports whether an existing hash was produced with weaker
// parameters than the supplied ones. Call after a successful login to
// transparently upgrade hashes.
func NeedsRehash(encodedHash string, params Argon2Params) (bool, error) {
	current, _, _, err := decodeHash(encodedHash)
	if err != nil {
		return false, err
	}
	return current.Memory < params.Memory ||
		current.Iterations < params.Iterations ||
		current.Parallelism < params.Parallelism ||
		current.KeyLength < params.KeyLength, nil
}

func decodeHash(encodedHash string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	if version != argon2.Version {
		return Argon2Params{}, nil, nil, ErrIncompatibleVersion
	}

	var params Argon2Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d",
		&params.Memory, &params.Iterations, &params.Parallelism); err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	params.SaltLength = uint32(len(salt))

	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidHash
	}
	params.KeyLength = uint32(len(key))

	return params, salt, key, nil
}
