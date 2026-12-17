package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/model"
)

func TestAPIKeyScopesAndStatus(t *testing.T) {
	scopes, err := normalizeAPIKeyScopes([]string{"apps:write", "apps:read", "apps:read"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(scopes) != 2 || scopes[0] != "apps:read" || scopes[1] != "apps:write" {
		t.Fatalf("unexpected normalized scopes: %v", scopes)
	}

	if _, err := normalizeAPIKeyScopes([]string{"admin:all"}); err == nil {
		t.Fatalf("expected error for unsupported scope")
	}
	if _, err := normalizeAPIKeyScopes(nil); err == nil {
		t.Fatalf("expected error for empty scopes")
	}

	if !hasAPIKeyScope("apps:write", "apps:read") {
		t.Fatalf("apps:write should imply apps:read")
	}
	if hasAPIKeyScope("apps:read", "apps:write") {
		t.Fatalf("apps:read must not imply apps:write")
	}

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)

	if got := apiKeyStatus(model.UserAPIKey{ExpiresAt: &future}, now); got != "active" {
		t.Fatalf("want active, got %s", got)
	}
	if got := apiKeyStatus(model.UserAPIKey{ExpiresAt: &past}, now); got != "expired" {
		t.Fatalf("want expired, got %s", got)
	}
	if got := apiKeyStatus(model.UserAPIKey{RevokedAt: &past}, now); got != "revoked" {
		t.Fatalf("want revoked, got %s", got)
	}
}

func TestExtractAPIKeyCredentials(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Basic auth
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodGet, "/openapi/v1/applications", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ak_123:sk_456")))
	c.Request = req
	ak, sk := extractAPIKeyCredentials(c)
	if ak != "ak_123" || sk != "sk_456" {
		t.Fatalf("Basic auth parsed (%q, %q), want (ak_123, sk_456)", ak, sk)
	}

	// Custom headers
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	req2 := httptest.NewRequest(http.MethodGet, "/openapi/v1/applications", nil)
	req2.Header.Set("X-Access-Key", "ak_hdr")
	req2.Header.Set("X-Secret-Key", "sk_hdr")
	c2.Request = req2
	ak2, sk2 := extractAPIKeyCredentials(c2)
	if ak2 != "ak_hdr" || sk2 != "sk_hdr" {
		t.Fatalf("Header auth parsed (%q, %q), want (ak_hdr, sk_hdr)", ak2, sk2)
	}
}

func TestOpenAPISpecEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := &Server{
		Cfg: &config.Config{
			FrontendOrigin: "https://sso.example.com",
			FrontendIssuer: "https://sso.example.com",
			FrontendSecure: true,
		},
	}
	r := NewRouter(srv)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/openapi/v1/openapi.json", nil)
	req.Host = "sso.example.com"
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200: %s", w.Code, w.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal openapi spec: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("unexpected openapi version: %v", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok || paths["/api/openapi/v1/applications"] == nil {
		t.Fatalf("missing /api/openapi/v1/applications in spec")
	}
}

func TestClientIPPrefersCloudflareHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("CF-Connecting-IP", "203.0.113.42")
	req.RemoteAddr = "10.0.0.1:12345"
	c.Request = req

	if got := clientIPFromContext(c); got != "203.0.113.42" {
		t.Fatalf("clientIP=%q want 203.0.113.42", got)
	}
}
