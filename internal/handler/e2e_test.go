package handler_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/handler"
	"github.com/delbertbeta/sso-rs/internal/model"
	"github.com/delbertbeta/sso-rs/internal/rpc"
	"github.com/delbertbeta/sso-rs/internal/rpc/pb"
	"github.com/delbertbeta/sso-rs/internal/session"
	"github.com/delbertbeta/sso-rs/internal/storage"
)

type stubS3 struct {
	existing map[string]bool
}

func (s *stubS3) PresignPutObject(_ context.Context, key string, _ time.Duration) (string, error) {
	return "https://r2.example.invalid/bucket/" + key + "?signed=1", nil
}

func (s *stubS3) ObjectExists(_ context.Context, key string) (bool, error) {
	return s.existing[key], nil
}

func encryptWithPEM(t *testing.T, pubPEM, plaintext string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		t.Fatalf("failed to decode public key PEM")
	}
	pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS1PublicKey: %v", err)
	}
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(plaintext))
	if err != nil {
		t.Fatalf("EncryptPKCS1v15: %v", err)
	}
	return base64.StdEncoding.EncodeToString(ct)
}

func TestFreshDBMigrations(t *testing.T) {
	rawURL := os.Getenv("SSO_FRESH_DB_URL")
	if rawURL == "" {
		t.Skip("set SSO_FRESH_DB_URL to run fresh DB migration test")
	}
	dsn, err := config.ParseMySQLURL(rawURL)
	if err != nil {
		t.Fatalf("ParseMySQLURL: %v", err)
	}
	db, err := storage.NewMySQL(dsn)
	if err != nil {
		t.Fatalf("NewMySQL: %v", err)
	}

	if err := storage.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations (1st): %v", err)
	}
	var migs []model.SeaQLMigration
	if err := db.Order("version asc").Find(&migs).Error; err != nil {
		t.Fatalf("query seaql_migrations: %v", err)
	}
	want := []string{
		"m20220101_000001_create_table",
		"m20220417_000001_add_image",
		"m20220807_132032_create_applications",
		"m20250831_000001_add_oidc_tables",
		"m20261217_000001_add_mfa_and_oidc_enhancements",
		"m20261217_000002_add_api_keys_and_audit_log",
	}
	if len(migs) != len(want) {
		t.Fatalf("migrations count=%d want=%d: %+v", len(migs), len(want), migs)
	}
	for i, w := range want {
		if migs[i].Version != w {
			t.Fatalf("migration[%d]=%q want %q", i, migs[i].Version, w)
		}
	}

	if err := storage.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations (2nd idempotent): %v", err)
	}

	// Verify persistent OIDC key creation + reload
	k1, err := crypto.LoadOrCreateOIDCKeys(db)
	if err != nil {
		t.Fatalf("LoadOrCreateOIDCKeys (1st): %v", err)
	}
	k2, err := crypto.LoadOrCreateOIDCKeys(db)
	if err != nil {
		t.Fatalf("LoadOrCreateOIDCKeys (2nd): %v", err)
	}
	if k1.KeyID != k2.KeyID || k1.JWK()["n"] != k2.JWK()["n"] {
		t.Fatalf("OIDC key not persisted across reloads")
	}
}

func TestFullE2EAgainstStaging(t *testing.T) {
	if os.Getenv("SSO_E2E") != "1" {
		t.Skip("set SSO_E2E=1 to run full E2E regression test")
	}

	gin.SetMode(gin.TestMode)
	_ = os.Chdir("../..")
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	db, err := storage.NewMySQL(cfg.MySQLDSN)
	if err != nil {
		t.Fatalf("NewMySQL: %v", err)
	}

	if err := storage.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations on staging: %v", err)
	}

	rdb := redis.NewClient(cfg.RedisOptions)
	t.Cleanup(func() { _ = rdb.Close() })
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("redis ping: %v", err)
	}

	realS3, err := storage.NewS3Store(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}
	presignedReal, err := realS3.PresignPutObject(context.Background(), "images/test-check.png", 5*time.Minute)
	if err != nil || !strings.Contains(presignedReal, "X-Amz-Signature=") {
		t.Fatalf("real S3 presign failed: url=%q err=%v", presignedReal, err)
	}

	s3Stub := &stubS3{existing: map[string]bool{}}
	sessStore := session.NewStore(rdb)

	oidcKeys, err := crypto.LoadOrCreateOIDCKeys(db)
	if err != nil {
		t.Fatalf("LoadOrCreateOIDCKeys: %v", err)
	}
	oidcKeys2, err := crypto.LoadOrCreateOIDCKeys(db)
	if err != nil || oidcKeys.KeyID != oidcKeys2.KeyID {
		t.Fatalf("OIDCKeys reload mismatch: %v vs %v (err=%v)", oidcKeys.KeyID, oidcKeys2.KeyID, err)
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RootDomain + " SSO",
		RPID:          cfg.WebAuthnRPID,
		RPOrigins:     cfg.WebAuthnRPOrigins,
	})
	if err != nil {
		t.Fatalf("webauthn.New: %v", err)
	}

	srv := &handler.Server{
		Cfg:      cfg,
		DB:       db,
		Sessions: sessStore,
		S3:       s3Stub,
		OIDCKeys: oidcKeys,
		WebAuthn: wa,
	}
	router := handler.NewRouter(srv)

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen grpc: %v", err)
	}
	grpcSrv := grpc.NewServer()
	pb.RegisterUserServiceServer(grpcSrv, rpc.NewUserService(cfg, db, sessStore))
	go func() { _ = grpcSrv.Serve(grpcLis) }()
	t.Cleanup(func() { grpcSrv.GracefulStop() })

	conn, err := grpc.NewClient(grpcLis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	grpcClient := pb.NewUserServiceClient(conn)

	suffix := uuid.NewString()[:8]
	user1Name := "e2e_u1_" + suffix
	user2Name := "e2e_u2_" + suffix
	var redisCookiesToClean []string
	var userIDsToClean []int32
	t.Cleanup(func() {
		ctx := context.Background()
		for _, c := range redisCookiesToClean {
			_ = sessStore.Destroy(ctx, c)
		}
		for _, uid := range userIDsToClean {
			_ = db.Exec("UPDATE `user` SET face_id = NULL WHERE id = ?", uid).Error
			_ = db.Delete(&model.User{}, "id = ?", uid).Error
		}
	})

	doJSON := func(method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", cfg.FrontendOrigin)
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	getRSA := func() (pubPEM, token string) {
		w := doJSON(http.MethodGet, "/api/crypto/rsa", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/crypto/rsa status=%d body=%s", w.Code, w.Body.String())
		}
		var resp struct {
			Code int `json:"code"`
			Data struct {
				PublicKey string `json:"public_key"`
				Expires   int    `json:"expires"`
				Token     string `json:"token"`
			} `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		redisCookiesToClean = append(redisCookiesToClean, resp.Data.Token)
		return resp.Data.PublicKey, resp.Data.Token
	}

	// 1. Hello world + CORS (including DELETE)
	w := doJSON(http.MethodGet, "/", nil)
	if w.Code != http.StatusOK || w.Body.String() != "<h1>Hello, World!</h1>" {
		t.Fatalf("GET / unexpected: %d %q", w.Code, w.Body.String())
	}

	// 2. Register user1 & user2
	pubPEM, rsaToken := getRSA()
	sha256Pass := strings.Repeat("a", 64)

	for _, u := range []struct{ name, nick, email string }{
		{user1Name, "NickOne", "u1@example.com"},
		{user2Name, "NickTwo", "u2@example.com"},
	} {
		w = doJSON(http.MethodPost, "/api/auth/register", map[string]string{
			"username":  u.name,
			"nickname":  u.nick,
			"email":     u.email,
			"password":  encryptWithPEM(t, pubPEM, sha256Pass),
			"rsa_token": rsaToken,
		})
		if w.Code != http.StatusOK {
			t.Fatalf("register %s failed: %d %s", u.name, w.Code, w.Body.String())
		}
		var dbUser model.User
		if err := db.Where("username = ?", u.name).First(&dbUser).Error; err != nil {
			t.Fatalf("lookup registered user %s: %v", u.name, err)
		}
		userIDsToClean = append(userIDsToClean, dbUser.ID)
	}
	user1ID, user2ID := userIDsToClean[0], userIDsToClean[1]

	// 3. Standard login (without 2FA)
	loginSimple := func(username string) *http.Cookie {
		w := doJSON(http.MethodPost, "/api/auth/login", map[string]string{
			"username":  username,
			"password":  encryptWithPEM(t, pubPEM, sha256Pass),
			"rsa_token": rsaToken,
		})
		if w.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", username, w.Code, w.Body.String())
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 Set-Cookie, got %d body=%s", len(cookies), w.Body.String())
		}
		redisCookiesToClean = append(redisCookiesToClean, cookies[0].Value)
		return cookies[0]
	}
	cookie1 := loginSimple(user1Name)
	cookie2 := loginSimple(user2Name)

	// 4. gRPC verification
	idResp, err := grpcClient.GetUserIdByCookie(context.Background(), &pb.GetUserIdByCookieRequest{Cookie: cookie1.Value})
	if err != nil || idResp.GetUserId() != user1ID {
		t.Fatalf("GetUserIdByCookie got=%v err=%v want=%d", idResp, err, user1ID)
	}

	// 5. Image + User face update
	w = doJSON(http.MethodPost, "/api/image", map[string]string{"image_type": "png"}, cookie1)
	var imgResp struct {
		Data struct {
			ImageID   string `json:"image_id"`
			ImagePath string `json:"image_path"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &imgResp)
	s3Stub.existing[imgResp.Data.ImagePath] = true
	w = doJSON(http.MethodPatch, "/api/image/"+imgResp.Data.ImageID, nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/image failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodPatch, "/api/user", map[string]string{
		"nickname":  "NickOneUpdated",
		"self_info": "hello go",
		"face_id":   imgResp.Data.ImageID,
	}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/user failed: %d %s", w.Code, w.Body.String())
	}

	// 5b. Change password for user2: wrong old password rejected, valid change updates credentials
	newSha256Pass := strings.Repeat("b", 64)
	w = doJSON(http.MethodPatch, "/api/user/password", map[string]string{
		"old_password": encryptWithPEM(t, pubPEM, strings.Repeat("c", 64)),
		"new_password": encryptWithPEM(t, pubPEM, newSha256Pass),
		"rsa_token":    rsaToken,
	}, cookie2)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":118`) {
		t.Fatalf("PATCH /api/user/password with wrong old password unexpected: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodPatch, "/api/user/password", map[string]string{
		"old_password": encryptWithPEM(t, pubPEM, sha256Pass),
		"new_password": encryptWithPEM(t, pubPEM, newSha256Pass),
		"rsa_token":    rsaToken,
	}, cookie2)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/user/password failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username":  user2Name,
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": rsaToken,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected old password login to fail after change, got %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username":  user2Name,
		"password":  encryptWithPEM(t, pubPEM, newSha256Pass),
		"rsa_token": rsaToken,
	})
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
		t.Fatalf("expected new password login to succeed, got %d %s", w.Code, w.Body.String())
	}
	redisCookiesToClean = append(redisCookiesToClean, w.Result().Cookies()[0].Value)

	// 6. 2FA (TOTP + Recovery Codes) & Passkey challenge endpoints
	w = doJSON(http.MethodGet, "/api/user/mfa", nil, cookie1)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"totp_enabled":false`) {
		t.Fatalf("GET /api/user/mfa unexpected: %d %s", w.Code, w.Body.String())
	}

	w = doJSON(http.MethodPost, "/api/user/mfa/totp/setup", nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("POST totp/setup failed: %d %s", w.Code, w.Body.String())
	}
	var setupResp struct {
		Data struct {
			Secret     string `json:"secret"`
			OtpauthURL string `json:"otpauth_url"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &setupResp)
	if setupResp.Data.Secret == "" || !strings.HasPrefix(setupResp.Data.OtpauthURL, "otpauth://totp/") {
		t.Fatalf("unexpected totp setup resp: %+v", setupResp)
	}

	// Bad code rejected (114)
	w = doJSON(http.MethodPost, "/api/user/mfa/totp/confirm", map[string]string{"code": "000000"}, cookie1)
	assertErrorCode(t, w, http.StatusBadRequest, 114)

	// Confirm with valid TOTP code -> returns 8 recovery codes
	validCode, err := totp.GenerateCode(setupResp.Data.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	w = doJSON(http.MethodPost, "/api/user/mfa/totp/confirm", map[string]string{"code": validCode}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("POST totp/confirm failed: %d %s", w.Code, w.Body.String())
	}
	var confirmResp struct {
		Data struct {
			RecoveryCodes []string `json:"recovery_codes"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &confirmResp)
	if len(confirmResp.Data.RecoveryCodes) != crypto.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", crypto.RecoveryCodeCount, len(confirmResp.Data.RecoveryCodes))
	}

	// Login now requires 2FA and sets NO session cookie
	w = doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username":  user1Name,
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": rsaToken,
	})
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 0 {
		t.Fatalf("expected 200 without cookie on 2FA challenge, got %d cookies=%d body=%s", w.Code, len(w.Result().Cookies()), w.Body.String())
	}
	var mfaLoginResp struct {
		Data struct {
			Requires2FA bool     `json:"requires_2fa"`
			MFAToken    string   `json:"mfa_token"`
			Methods     []string `json:"methods"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &mfaLoginResp)
	if !mfaLoginResp.Data.Requires2FA || mfaLoginResp.Data.MFAToken == "" {
		t.Fatalf("expected requires_2fa + mfa_token, got %+v", mfaLoginResp)
	}
	redisCookiesToClean = append(redisCookiesToClean, mfaLoginResp.Data.MFAToken)

	// Step 2: bad TOTP fails (114), valid TOTP succeeds + issues session cookie
	w = doJSON(http.MethodPost, "/api/auth/login/2fa/totp", map[string]string{
		"mfa_token": mfaLoginResp.Data.MFAToken,
		"code":      "111111",
	})
	assertErrorCode(t, w, http.StatusBadRequest, 114)

	validCode, _ = totp.GenerateCode(setupResp.Data.Secret, time.Now().UTC())
	w = doJSON(http.MethodPost, "/api/auth/login/2fa/totp", map[string]string{
		"mfa_token": mfaLoginResp.Data.MFAToken,
		"code":      validCode,
	})
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
		t.Fatalf("2FA TOTP verify failed: %d cookies=%d body=%s", w.Code, len(w.Result().Cookies()), w.Body.String())
	}
	redisCookiesToClean = append(redisCookiesToClean, w.Result().Cookies()[0].Value)

	// Step 2 via single-use recovery code
	w = doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username":  user1Name,
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": rsaToken,
	})
	_ = json.Unmarshal(w.Body.Bytes(), &mfaLoginResp)
	rc0 := confirmResp.Data.RecoveryCodes[0]
	w = doJSON(http.MethodPost, "/api/auth/login/2fa/totp", map[string]string{
		"mfa_token": mfaLoginResp.Data.MFAToken,
		"code":      rc0,
	})
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
		t.Fatalf("2FA recovery code verify failed: %d body=%s", w.Code, w.Body.String())
	}
	redisCookiesToClean = append(redisCookiesToClean, w.Result().Cookies()[0].Value)

	// Reusing same recovery code must fail
	w = doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username":  user1Name,
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": rsaToken,
	})
	_ = json.Unmarshal(w.Body.Bytes(), &mfaLoginResp)
	redisCookiesToClean = append(redisCookiesToClean, mfaLoginResp.Data.MFAToken)
	w = doJSON(http.MethodPost, "/api/auth/login/2fa/totp", map[string]string{
		"mfa_token": mfaLoginResp.Data.MFAToken,
		"code":      rc0,
	})
	assertErrorCode(t, w, http.StatusBadRequest, 114)

	// Passkey begin registration & discoverable login options
	w = doJSON(http.MethodPost, "/api/user/mfa/passkey/register/begin", nil, cookie1)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"challenge_token"`) {
		t.Fatalf("passkey register/begin failed: %d %s", w.Code, w.Body.String())
	}
	var pkBegin struct {
		Data struct {
			ChallengeToken string `json:"challenge_token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &pkBegin)
	redisCookiesToClean = append(redisCookiesToClean, pkBegin.Data.ChallengeToken)

	w = doJSON(http.MethodPost, "/api/auth/passkey/login/begin", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"challenge_token"`) {
		t.Fatalf("passkey login/begin failed: %d %s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &pkBegin)
	redisCookiesToClean = append(redisCookiesToClean, pkBegin.Data.ChallengeToken)

	// Disable TOTP cleanly
	validCode, _ = totp.GenerateCode(setupResp.Data.Secret, time.Now().UTC())
	w = doJSON(http.MethodDelete, "/api/user/mfa/totp", map[string]string{"code": validCode}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE totp failed: %d %s", w.Code, w.Body.String())
	}

	// 7. Applications (multi-URI create + PATCH + multi-secret)
	w = doJSON(http.MethodPost, "/api/application", map[string]any{
		"name":          "AppOne",
		"description":   "Test OIDC App",
		"homepage_url":  "https://app.example.com",
		"redirect_uris": []string{"https://app.example.com/callback"},
		"icon_id":       imgResp.Data.ImageID,
	}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/application failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/application", nil, cookie1)
	var appListResp struct {
		Data struct {
			Applications []struct {
				ID string `json:"id"`
			} `json:"applications"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &appListResp)
	appID := appListResp.Data.Applications[0].ID

	// PATCH application to add a 2nd redirect_uri
	w = doJSON(http.MethodPatch, "/api/application/"+appID, map[string]any{
		"name":          "AppOneEdited",
		"description":   "Updated desc",
		"homepage_url":  "https://app.example.com",
		"redirect_uris": []string{"https://app.example.com/callback", "https://app.example.com/cb2"},
	}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/application failed: %d %s", w.Code, w.Body.String())
	}

	// Create 2 secrets (test matching the 2nd rotated secret!)
	createSecret := func() string {
		w := doJSON(http.MethodPost, "/api/application/"+appID+"/secrets", nil, cookie1)
		if w.Code != http.StatusOK {
			t.Fatalf("POST secret failed: %d %s", w.Code, w.Body.String())
		}
		var r struct {
			Data struct {
				ApplicationSecret struct {
					Secret string `json:"secret"`
				} `json:"application_secret"`
			} `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		return r.Data.ApplicationSecret.Secret
	}
	_ = createSecret()
	secret2 := createSecret()

	// 8. Production OIDC Flow (Discovery -> GET authorize -> Client info -> POST consent -> silent 2nd GET -> PKCE + Basic Auth + nonce + Refresh Token -> UserInfo)
	w = doJSON(http.MethodGet, "/.well-known/openid-configuration", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"refresh_token"`) || !strings.Contains(w.Body.String(), `"S256"`) {
		t.Fatalf("openid-configuration unexpected: %d %s", w.Code, w.Body.String())
	}
	var disc struct {
		Issuer string `json:"issuer"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &disc)

	w = doJSON(http.MethodGet, "/.well-known/jwks.json", nil)
	var jwksResp struct {
		Keys []map[string]string `json:"keys"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &jwksResp)

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	chSum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(chSum[:])

	authQuery := fmt.Sprintf("response_type=code&client_id=%s&redirect_uri=%s&scope=%s&state=st123&nonce=nc456&code_challenge=%s&code_challenge_method=S256",
		url.QueryEscape(appID),
		url.QueryEscape("https://app.example.com/cb2"),
		url.QueryEscape("openid profile email"),
		url.QueryEscape(codeChallenge),
	)

	// Unauthenticated GET /api/oidc/authorize -> redirects to frontend /auth/login
	w = doJSON(http.MethodGet, "/api/oidc/authorize?"+authQuery, nil)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), cfg.FrontendOrigin+"/auth/login?") {
		t.Fatalf("expected 302 to login, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// Authenticated GET /api/oidc/authorize (first time, user2) -> redirects to frontend /oidc/consent
	w = doJSON(http.MethodGet, "/api/oidc/authorize?"+authQuery, nil, cookie2)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), cfg.FrontendOrigin+"/oidc/consent?") {
		t.Fatalf("expected 302 to consent, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// Non-creator user2 can fetch public client metadata for Consent page!
	w = doJSON(http.MethodGet, "/api/oidc/client/"+appID, nil, cookie2)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"AppOneEdited"`) || strings.Contains(w.Body.String(), secret2[:8]) {
		t.Fatalf("GET /api/oidc/client failed or leaked secret: %d %s", w.Code, w.Body.String())
	}

	// User2 clicks "Consent" -> POST /api/oidc/authorize returns {redirect_to}
	w = doJSON(http.MethodPost, "/api/oidc/authorize", map[string]string{
		"response_type":         "code",
		"client_id":             appID,
		"redirect_uri":          "https://app.example.com/cb2",
		"scope":                 "openid profile email",
		"state":                 "st123",
		"nonce":                 "nc456",
		"code_challenge":        codeChallenge,
		"code_challenge_method": "S256",
	}, cookie2)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/oidc/authorize failed: %d %s", w.Code, w.Body.String())
	}
	var consentResp struct {
		Data struct {
			RedirectTo string `json:"redirect_to"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &consentResp)
	loc, _ := url.Parse(consentResp.Data.RedirectTo)
	code1 := loc.Query().Get("code")
	if code1 == "" || loc.Query().Get("state") != "st123" {
		t.Fatalf("unexpected consent redirect_to: %q", consentResp.Data.RedirectTo)
	}

	// Second GET /api/oidc/authorize for user2 & same app skips consent silently!
	w = doJSON(http.MethodGet, "/api/oidc/authorize?"+authQuery, nil, cookie2)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "https://app.example.com/cb2?") {
		t.Fatalf("expected silent 302 to callback on repeat grant, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	postTokenBasic := func(vals url.Values, id, sec string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/oidc/token", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			req.SetBasicAuth(id, sec)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Wrong PKCE verifier fails (109) and rolls back
	w = postTokenBasic(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code1},
		"redirect_uri":  {"https://app.example.com/cb2"},
		"code_verifier": {"wrong-verifier"},
	}, appID, secret2)
	assertErrorCode(t, w, http.StatusBadRequest, 109)

	// Valid PKCE + Basic Auth with 2nd rotated secret succeeds!
	w = postTokenBasic(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code1},
		"redirect_uri":  {"https://app.example.com/cb2"},
		"code_verifier": {codeVerifier},
	}, appID, secret2)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/oidc/token failed: %d %s", w.Code, w.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp)

	// Verify id_token signature, sub, iss, nonce against JWKS
	nBytes, _ := base64.RawURLEncoding.DecodeString(jwksResp.Keys[0]["n"])
	eBytes, _ := base64.RawURLEncoding.DecodeString(jwksResp.Keys[0]["e"])
	pubFromJWK := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}
	parsedJWT, err := jwt.Parse(tokResp.IDToken, func(tok *jwt.Token) (any, error) {
		return pubFromJWK, nil
	})
	if err != nil || !parsedJWT.Valid {
		t.Fatalf("id_token verify failed: %v", err)
	}
	claims := parsedJWT.Claims.(jwt.MapClaims)
	if claims["sub"] != strconv.Itoa(int(user2ID)) || claims["nonce"] != "nc456" || claims["iss"] != disc.Issuer {
		t.Fatalf("unexpected id_token claims: %+v", claims)
	}

	// Refresh token rotation
	w = postTokenBasic(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
	}, appID, secret2)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh_token exchange failed: %d %s", w.Code, w.Body.String())
	}
	var refreshedResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &refreshedResp)
	if refreshedResp.AccessToken == "" || refreshedResp.RefreshToken == tokResp.RefreshToken {
		t.Fatalf("refresh token did not rotate: %+v", refreshedResp)
	}
	// Old refresh token rejected
	w = postTokenBasic(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
	}, appID, secret2)
	assertErrorCode(t, w, http.StatusBadRequest, 109)

	// UserInfo with refreshed access_token returns string sub + user2 info
	req := httptest.NewRequest(http.MethodGet, "/api/oidc/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+refreshedResp.AccessToken)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fmt.Sprintf(`"sub":"%d"`, user2ID)) {
		t.Fatalf("userinfo unexpected: %d %s", w.Code, w.Body.String())
	}

	// 9. Logout destroys session
	w = doJSON(http.MethodPost, "/api/auth/logout", nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", w.Code, w.Body.String())
	}
	_, err = grpcClient.GetUserIdByCookie(context.Background(), &pb.GetUserIdByCookieRequest{Cookie: cookie1.Value})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected gRPC Internal after logout, got %v", err)
	}
}

func TestOIDCPublicCORS(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const frontendOrigin = "https://sso.staging.delbertbeta.life"
	const thirdPartyOrigin = "https://oidc-playground.akamai.com"

	router := handler.NewRouter(&handler.Server{
		Cfg: &config.Config{
			FrontendOrigin: frontendOrigin,
			BackendOrigin:  frontendOrigin,
		},
	})

	// Discovery GET from third-party origin succeeds with wildcard CORS and advertises "none".
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	req.Header.Set("Origin", thirdPartyOrigin)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(w.Body.String(), `"none"`) {
		t.Fatalf("discovery CORS unexpected: status=%d acao=%q body=%s", w.Code, w.Header().Get("Access-Control-Allow-Origin"), w.Body.String())
	}

	// Preflight on all public OIDC endpoints succeeds for third-party origins without credentials.
	for _, tc := range []struct{ path, method string }{
		{"/.well-known/openid-configuration", http.MethodGet},
		{"/.well-known/jwks.json", http.MethodGet},
		{"/api/oidc/token", http.MethodPost},
		{"/api/oidc/userinfo", http.MethodGet},
	} {
		req := httptest.NewRequest(http.MethodOptions, tc.path, nil)
		req.Header.Set("Origin", thirdPartyOrigin)
		req.Header.Set("Access-Control-Request-Method", tc.method)
		req.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "*" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("preflight %s unexpected: status=%d acao=%q acac=%q", tc.path, w.Code, w.Header().Get("Access-Control-Allow-Origin"), w.Header().Get("Access-Control-Allow-Credentials"))
		}
	}

	// Cookie-authenticated endpoints remain restricted to FrontendOrigin.
	req = httptest.NewRequest(http.MethodGet, "/api/user", nil)
	req.Header.Set("Origin", thirdPartyOrigin)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for third-party /api/user, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodOptions, "/api/user", nil)
	req.Header.Set("Origin", frontendOrigin)
	req.Header.Set("Access-Control-Request-Method", http.MethodGet)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != frontendOrigin || w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("frontend /api/user preflight unexpected: status=%d acao=%q acac=%q", w.Code, w.Header().Get("Access-Control-Allow-Origin"), w.Header().Get("Access-Control-Allow-Credentials"))
	}
}

func assertErrorCode(t *testing.T, w *httptest.ResponseRecorder, wantStatus, wantCode int) {
	t.Helper()
	if w.Code != wantStatus {
		t.Fatalf("status=%d want=%d body=%s", w.Code, wantStatus, w.Body.String())
	}
	var resp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error body %q: %v", w.Body.String(), err)
	}
	if resp.Code != wantCode {
		t.Fatalf("error code=%d want=%d body=%s", resp.Code, wantCode, w.Body.String())
	}
}
