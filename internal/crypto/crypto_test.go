package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestPBKDF2MatchesRustGoldenVectors(t *testing.T) {
	// Golden vectors generated directly by Rust pbkdf2 0.12.2 (`sso-rs` util::hash_password).
	cases := []struct {
		name     string
		password string
		salt     string
		wantHash string
	}{
		{
			name:     "sha256-hex-password",
			password: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			salt:     "AQIDBAUGBwgJCgsMDQ4PEA",
			wantHash: "M03lJNJiIZujkwGgqE7qNS1mrSaYs7S7O+M2e1+h/vs",
		},
		{
			name:     "salt-with-plus-and-slash",
			password: "hello-world-password",
			salt:     "+//+Pj/4/H6/79/Pn49/bw",
			wantHash: "cJx73wV0sY1DFXWT49JtzWowh5FL/X6oaeZqnHXWym4",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			salt, hash, err := HashPassword(tc.password, tc.salt)
			if err != nil {
				t.Fatalf("HashPassword error: %v", err)
			}
			if salt != tc.salt {
				t.Fatalf("salt mismatch: got %q want %q", salt, tc.salt)
			}
			if hash != tc.wantHash {
				t.Fatalf("hash mismatch:\n got  %q\n want %q", hash, tc.wantHash)
			}
			ok, err := VerifyPassword(tc.password, tc.salt, tc.wantHash)
			if err != nil || !ok {
				t.Fatalf("VerifyPassword failed: ok=%v err=%v", ok, err)
			}
			ok, err = VerifyPassword(tc.password+"x", tc.salt, tc.wantHash)
			if err != nil || ok {
				t.Fatalf("VerifyPassword unexpectedly matched wrong password: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestPBKDF2RandomSaltRoundTrip(t *testing.T) {
	salt, hash, err := HashPassword("my-secret-pass", "")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if len(salt) != 22 {
		t.Fatalf("expected 22-char unpadded b64 salt, got len=%d (%q)", len(salt), salt)
	}
	ok, err := VerifyPassword("my-secret-pass", salt, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword failed: ok=%v err=%v", ok, err)
	}
}

func TestLoginRSARoundTrip(t *testing.T) {
	privPEM, pubPEM, err := GenerateLoginRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateLoginRSAKeyPair error: %v", err)
	}
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil || block.Type != "RSA PUBLIC KEY" {
		t.Fatalf("unexpected public key PEM block: %+v", block)
	}
	pubKey, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS1PublicKey error: %v", err)
	}

	plaintext := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cipherBytes, err := rsa.EncryptPKCS1v15(rand.Reader, pubKey, []byte(plaintext))
	if err != nil {
		t.Fatalf("EncryptPKCS1v15 error: %v", err)
	}

	got, validUTF8, err := DecryptRSAContent(privPEM, base64.StdEncoding.EncodeToString(cipherBytes))
	if err != nil || !validUTF8 {
		t.Fatalf("DecryptRSAContent failed: validUTF8=%v err=%v", validUTF8, err)
	}
	if got != plaintext {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plaintext)
	}
}

func TestOIDCKeysSignAndJWK(t *testing.T) {
	keys, err := NewOIDCKeys()
	if err != nil {
		t.Fatalf("NewOIDCKeys error: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tokStr, err := keys.SignIDToken("https://sso.example.com/", "7", "app-1", "nonce-123", now, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("SignIDToken error: %v", err)
	}

	parsed, err := jwt.Parse(tokStr, func(tok *jwt.Token) (any, error) {
		return &keys.PrivateKey.PublicKey, nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("JWT verification failed: err=%v", err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if claims["nonce"] != "nonce-123" {
		t.Fatalf("expected nonce claim, got %+v", claims)
	}
	jwk := keys.JWK()
	if jwk["kty"] != "RSA" || jwk["alg"] != "RS256" || jwk["kid"] != "1" || jwk["e"] != "AQAB" || jwk["n"] == "" {
		t.Fatalf("unexpected JWK: %+v", jwk)
	}
}

func TestTOTPAndRecoveryAndPKCE(t *testing.T) {
	secret, otpURL, err := GenerateTOTP("delbertbeta.life", "alice")
	if err != nil || secret == "" || otpURL == "" {
		t.Fatalf("GenerateTOTP failed: secret=%q url=%q err=%v", secret, otpURL, err)
	}
	codes, err := GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatalf("GenerateRecoveryCodes failed: len=%d err=%v", len(codes), err)
	}
	if HashRecoveryCode(codes[0]) != HashRecoveryCode(codes[0]+" ") {
		t.Fatalf("recovery code hash normalization mismatch")
	}

	// RFC 7636 Appendix B test vector
	const (
		verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)
	if !VerifyPKCE(verifier, challenge, "S256") {
		t.Fatalf("expected RFC 7636 S256 vector to verify")
	}
	if VerifyPKCE("wrong", challenge, "S256") {
		t.Fatalf("expected wrong verifier to fail")
	}
}
