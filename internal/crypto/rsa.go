package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

// GenerateLoginRSAKeyPair generates a 1024-bit RSA keypair encoded in PKCS#1 PEM,
// matching OpenSSL Rsa::generate(1024) + private_key_to_pem / public_key_to_pem.
func GenerateLoginRSAKeyPair() (privatePEM string, publicPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return "", "", err
	}
	privBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	pubBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey),
	})
	return string(privBytes), string(pubBytes), nil
}

// DecryptRSAContent decrypts base64-encoded PKCS#1 v1.5 ciphertext and trims NUL bytes.
// Returns (plaintext, true, nil) on valid UTF-8, ("", false, nil) on invalid UTF-8,
// and an error on PEM/RSA decryption failure.
func DecryptRSAContent(privatePEM string, contentB64 string) (string, bool, error) {
	block, _ := pem.Decode([]byte(privatePEM))
	if block == nil {
		return "", false, errors.New("invalid private key PEM")
	}

	var privKey *rsa.PrivateKey
	var err error
	if privKey, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		parsed, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			return "", false, err
		}
		var ok bool
		privKey, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return "", false, errors.New("key is not RSA private key")
		}
	}

	cipherBytes, err := base64.StdEncoding.DecodeString(contentB64)
	if err != nil {
		cipherBytes = nil
	}

	plain, err := rsa.DecryptPKCS1v15(rand.Reader, privKey, cipherBytes)
	if err != nil {
		return "", false, err
	}

	if !utf8.Valid(plain) {
		return "", false, nil
	}
	return strings.Trim(string(plain), "\x00"), true, nil
}

// OIDCKeys holds the in-memory 2048-bit RSA key used to sign OIDC ID tokens.
// Matches Rust OidcKeys::new() (ephemeral per-process key with kid="1").
type OIDCKeys struct {
	PrivateKey *rsa.PrivateKey
}

func NewOIDCKeys() (*OIDCKeys, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate OIDC RSA key: %w", err)
	}
	return &OIDCKeys{PrivateKey: key}, nil
}

type OIDCClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

func (k *OIDCKeys) SignIDToken(issuer, sub, aud string, now, expiresAt time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss": issuer,
		"sub": sub,
		"aud": aud,
		"exp": expiresAt.Unix(),
		"iat": now.Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(k.PrivateKey)
}

func (k *OIDCKeys) JWK() map[string]string {
	pub := &k.PrivateKey.PublicKey
	eBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(eBuf, uint64(pub.E))
	// Trim leading zero bytes to match OpenSSL BIGNUM::to_vec().
	for len(eBuf) > 1 && eBuf[0] == 0 {
		eBuf = eBuf[1:]
	}
	return map[string]string{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": "1",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(eBuf),
	}
}
