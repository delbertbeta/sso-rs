package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/model"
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
	privKey, err := ParseRSAPrivateKeyPEM(privatePEM)
	if err != nil {
		return "", false, err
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

func ParseRSAPrivateKeyPEM(privatePEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(privatePEM))
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("key is not RSA private key")
	}
	return key, nil
}

// OIDCKeys holds the RSA signing key used for OIDC ID tokens and JWKS.
type OIDCKeys struct {
	KeyID      string
	PrivateKey *rsa.PrivateKey
}

func NewOIDCKeys() (*OIDCKeys, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate OIDC RSA key: %w", err)
	}
	return &OIDCKeys{KeyID: "1", PrivateKey: key}, nil
}

// LoadOrCreateOIDCKeys loads the latest RSA key from the `oidc_keys` table,
// or generates and persists a new 2048-bit key if none exists yet.
func LoadOrCreateOIDCKeys(db *gorm.DB) (*OIDCKeys, error) {
	var rec model.OIDCKey
	err := db.Order("id desc").First(&rec).Error
	if err == nil {
		privKey, parseErr := ParseRSAPrivateKeyPEM(rec.PrivateKeyPEM)
		if parseErr != nil {
			return nil, fmt.Errorf("parse stored oidc key %d: %w", rec.ID, parseErr)
		}
		return &OIDCKeys{
			KeyID:      strconv.Itoa(int(rec.ID)),
			PrivateKey: privKey,
		}, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("query oidc_keys: %w", err)
	}

	keys, err := NewOIDCKeys()
	if err != nil {
		return nil, err
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(keys.PrivateKey),
	}))
	now := time.Now().UTC()
	jwkBytes, _ := json.Marshal(keys.JWK())
	newRec := model.OIDCKey{
		PrivateKeyPEM: privPEM,
		PublicJWK:     string(jwkBytes),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := db.Create(&newRec).Error; err != nil {
		return nil, fmt.Errorf("persist oidc key: %w", err)
	}
	keys.KeyID = strconv.Itoa(int(newRec.ID))
	// Update stored public_jwk with the assigned DB kid.
	updatedJWK, _ := json.Marshal(keys.JWK())
	_ = db.Model(&newRec).Update("public_jwk", string(updatedJWK)).Error
	return keys, nil
}

func (k *OIDCKeys) SignIDToken(issuer, sub, aud, nonce string, now, expiresAt time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss": issuer,
		"sub": sub,
		"aud": aud,
		"exp": expiresAt.Unix(),
		"iat": now.Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	if k.KeyID != "" {
		token.Header["kid"] = k.KeyID
	}
	return token.SignedString(k.PrivateKey)
}

func (k *OIDCKeys) JWK() map[string]string {
	pub := &k.PrivateKey.PublicKey
	eBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(eBuf, uint64(pub.E))
	for len(eBuf) > 1 && eBuf[0] == 0 {
		eBuf = eBuf[1:]
	}
	kid := k.KeyID
	if kid == "" {
		kid = "1"
	}
	return map[string]string{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(eBuf),
	}
}
