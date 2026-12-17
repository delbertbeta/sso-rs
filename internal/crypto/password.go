package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/pbkdf2"
)

const (
	pbkdf2Iterations = 600_000
	pbkdf2KeyLen     = 32
	pbkdf2SaltBytes  = 16
)

// HashPassword replicates Rust pbkdf2 0.12.2 (`Pbkdf2.hash_password`) defaults:
// PBKDF2-HMAC-SHA256, 600,000 iterations, 32-byte output, unpadded standard Base64
// salt (16 random bytes) and output hash.
func HashPassword(password string, saltOpt string) (string, string, error) {
	var saltBytes []byte
	var saltStr string
	var err error

	if saltOpt == "" {
		saltBytes = make([]byte, pbkdf2SaltBytes)
		if _, err = rand.Read(saltBytes); err != nil {
			return "", "", fmt.Errorf("generate salt: %w", err)
		}
		saltStr = base64.RawStdEncoding.EncodeToString(saltBytes)
	} else {
		saltBytes, err = base64.RawStdEncoding.DecodeString(saltOpt)
		if err != nil {
			return "", "", fmt.Errorf("decode salt: %w", err)
		}
		saltStr = saltOpt
	}

	derived := pbkdf2.Key([]byte(password), saltBytes, pbkdf2Iterations, pbkdf2KeyLen, sha256.New)
	hashStr := base64.RawStdEncoding.EncodeToString(derived)
	return saltStr, hashStr, nil
}

func VerifyPassword(password, salt, hashedPass string) (bool, error) {
	_, computed, err := HashPassword(password, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(hashedPass)) == 1, nil
}
