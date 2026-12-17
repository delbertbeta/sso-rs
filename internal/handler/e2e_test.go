package handler_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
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
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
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

	// First run creates all tables and records all 4 migrations.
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
	}
	if len(migs) != len(want) {
		t.Fatalf("migrations count=%d want=%d: %+v", len(migs), len(want), migs)
	}
	for i, w := range want {
		if migs[i].Version != w {
			t.Fatalf("migration[%d]=%q want %q", i, migs[i].Version, w)
		}
	}

	// Second run must be a clean no-op.
	if err := storage.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations (2nd idempotent): %v", err)
	}
}

func TestFullE2EAgainstStaging(t *testing.T) {
	if os.Getenv("SSO_E2E") != "1" {
		t.Skip("set SSO_E2E=1 to run full E2E regression test")
	}

	gin.SetMode(gin.TestMode)
	// Load .env from repo root.
	_ = os.Chdir("../..")
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	db, err := storage.NewMySQL(cfg.MySQLDSN)
	if err != nil {
		t.Fatalf("NewMySQL: %v", err)
	}

	// Verify RunMigrations is a clean no-op against existing staging seaql_migrations.
	if err := storage.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations on staging: %v", err)
	}

	rdb := redis.NewClient(cfg.RedisOptions)
	t.Cleanup(func() { _ = rdb.Close() })
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("redis ping: %v", err)
	}

	// Verify real S3 presigner works with staging R2 config.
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
	oidcKeys, err := crypto.NewOIDCKeys()
	if err != nil {
		t.Fatalf("NewOIDCKeys: %v", err)
	}

	srv := &handler.Server{
		Cfg:      cfg,
		DB:       db,
		Sessions: sessStore,
		S3:       s3Stub,
		OIDCKeys: oidcKeys,
	}
	router := handler.NewRouter(srv)

	// Start in-process gRPC server on ephemeral port.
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

	// Track created test entities and Redis keys for thorough cleanup.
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
			// Cascades to image, application, application_secret, authorization_code, token.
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
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal rsa: %v", err)
		}
		if resp.Code != 0 || resp.Data.Expires != 600 || resp.Data.Token == "" {
			t.Fatalf("unexpected rsa resp: %+v", resp)
		}
		redisCookiesToClean = append(redisCookiesToClean, resp.Data.Token)
		return resp.Data.PublicKey, resp.Data.Token
	}

	// 1. Hello world + CORS
	w := doJSON(http.MethodGet, "/", nil)
	if w.Code != http.StatusOK || w.Body.String() != "<h1>Hello, World!</h1>" {
		t.Fatalf("GET / unexpected: %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != cfg.FrontendOrigin {
		t.Fatalf("CORS origin got=%q want=%q", got, cfg.FrontendOrigin)
	}
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("CORS credentials got=%q want=true", got)
	}

	// 2. Register validation + edge cases + success
	pubPEM, rsaToken := getRSA()
	sha256Pass := strings.Repeat("a", 64)

	// Padding space rejected (code 105)
	w = doJSON(http.MethodPost, "/api/auth/register", map[string]string{
		"username":  " " + user1Name,
		"nickname":  "Nick1",
		"email":     "u1@example.com",
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": rsaToken,
	})
	assertErrorCode(t, w, http.StatusBadRequest, 105)

	// Invalid RSA token (code 101)
	w = doJSON(http.MethodPost, "/api/auth/register", map[string]string{
		"username":  user1Name,
		"nickname":  "Nick1",
		"email":     "u1@example.com",
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": "not-a-valid-token",
	})
	assertErrorCode(t, w, http.StatusBadRequest, 101)

	// Wrong password length != 64 (code 103)
	w = doJSON(http.MethodPost, "/api/auth/register", map[string]string{
		"username":  user1Name,
		"nickname":  "Nick1",
		"email":     "u1@example.com",
		"password":  encryptWithPEM(t, pubPEM, "too-short"),
		"rsa_token": rsaToken,
	})
	assertErrorCode(t, w, http.StatusBadRequest, 103)

	// Registration disabled flag (code 112)
	cfg.DisableUserRegistration = true
	w = doJSON(http.MethodPost, "/api/auth/register", map[string]string{})
	assertErrorCode(t, w, http.StatusForbidden, 112)
	cfg.DisableUserRegistration = false

	// Valid registration user1 & user2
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

	// Duplicate username (code 100)
	w = doJSON(http.MethodPost, "/api/auth/register", map[string]string{
		"username":  user1Name,
		"nickname":  "NickOne",
		"email":     "u1@example.com",
		"password":  encryptWithPEM(t, pubPEM, sha256Pass),
		"rsa_token": rsaToken,
	})
	assertErrorCode(t, w, http.StatusBadRequest, 100)

	// 3. Login failure + success + cookie attributes
	w = doJSON(http.MethodPost, "/api/auth/login", map[string]string{
		"username":  user1Name,
		"password":  encryptWithPEM(t, pubPEM, strings.Repeat("b", 64)),
		"rsa_token": rsaToken,
	})
	assertErrorCode(t, w, http.StatusBadRequest, 104)

	loginUser := func(username string) *http.Cookie {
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
			t.Fatalf("expected 1 Set-Cookie, got %d", len(cookies))
		}
		ck := cookies[0]
		if ck.Name != cfg.SessionCookieKey || ck.Domain != cfg.RootDomain || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.MaxAge != 60*60*24*15 {
			t.Fatalf("unexpected login cookie: %+v", ck)
		}
		redisCookiesToClean = append(redisCookiesToClean, ck.Value)
		return ck
	}
	cookie1 := loginUser(user1Name)
	cookie2 := loginUser(user2Name)

	// 4. gRPC UserService (GetUserIdByCookie + GetUser)
	_, err = grpcClient.GetUserIdByCookie(context.Background(), &pb.GetUserIdByCookieRequest{Cookie: "bad-cookie"})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected gRPC Internal for bad cookie, got %v", err)
	}
	idResp, err := grpcClient.GetUserIdByCookie(context.Background(), &pb.GetUserIdByCookieRequest{Cookie: cookie1.Value})
	if err != nil || idResp.GetUserId() != user1ID {
		t.Fatalf("GetUserIdByCookie got=%v err=%v want=%d", idResp, err, user1ID)
	}
	usersResp, err := grpcClient.GetUser(context.Background(), &pb.GetUserRequest{UserId: []int32{user1ID, 99999999}})
	if err != nil || len(usersResp.GetUsers()) != 1 || usersResp.GetUsers()[user1ID].GetUsername() != user1Name {
		t.Fatalf("GetUser unexpected: %+v err=%v", usersResp, err)
	}

	// 5. Image POST + PATCH + permission checks
	w = doJSON(http.MethodPost, "/api/image", map[string]string{"image_type": "png"})
	assertErrorCode(t, w, http.StatusUnauthorized, 106)

	w = doJSON(http.MethodPost, "/api/image", map[string]string{"image_type": "exe"}, cookie1)
	assertErrorCode(t, w, http.StatusBadRequest, 105)

	w = doJSON(http.MethodPost, "/api/image", map[string]string{"image_type": "png"}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/image failed: %d %s", w.Code, w.Body.String())
	}
	var imgResp struct {
		Code int `json:"code"`
		Data struct {
			ImageID   string `json:"image_id"`
			ImagePath string `json:"image_path"`
			Token     struct {
				PresignedURL string `json:"presigned_url"`
			} `json:"token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &imgResp)
	if imgResp.Data.ImageID == "" || !strings.HasPrefix(imgResp.Data.ImagePath, "images/") {
		t.Fatalf("unexpected image resp: %+v", imgResp)
	}

	// Not uploaded to S3 yet -> 404 (107)
	w = doJSON(http.MethodPatch, "/api/image/"+imgResp.Data.ImageID, nil, cookie1)
	assertErrorCode(t, w, http.StatusNotFound, 107)

	// Other user cannot confirm -> 403 (403)
	w = doJSON(http.MethodPatch, "/api/image/"+imgResp.Data.ImageID, nil, cookie2)
	assertErrorCode(t, w, http.StatusForbidden, 403)

	// Un-uploaded icon rejected by POST /api/application -> 400 (108)
	w = doJSON(http.MethodPost, "/api/application", map[string]string{
		"name":          "AppOne",
		"homepage_url":  "https://app.example.com",
		"redirect_uris": "https://app.example.com/callback",
		"icon_id":       imgResp.Data.ImageID,
	}, cookie1)
	assertErrorCode(t, w, http.StatusBadRequest, 108)

	// Mark object present in S3 and confirm upload
	s3Stub.existing[imgResp.Data.ImagePath] = true
	w = doJSON(http.MethodPatch, "/api/image/"+imgResp.Data.ImageID, nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/image failed: %d %s", w.Code, w.Body.String())
	}
	// Idempotent second PATCH
	w = doJSON(http.MethodPatch, "/api/image/"+imgResp.Data.ImageID, nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/image (2nd) failed: %d %s", w.Code, w.Body.String())
	}

	// 6. User GET + PATCH
	// User2 trying to use User1's face_id -> 400 (108)
	w = doJSON(http.MethodPatch, "/api/user", map[string]string{
		"nickname":  "NickTwoEdit",
		"self_info": "bio",
		"face_id":   imgResp.Data.ImageID,
	}, cookie2)
	assertErrorCode(t, w, http.StatusBadRequest, 108)

	// User1 updates profile with own face_id
	w = doJSON(http.MethodPatch, "/api/user", map[string]string{
		"nickname":  "NickOneUpdated",
		"self_info": "hello go",
		"face_id":   imgResp.Data.ImageID,
	}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH /api/user failed: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/user", nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/user failed: %d %s", w.Code, w.Body.String())
	}
	var userResp struct {
		Code int `json:"code"`
		Data struct {
			ID       int32   `json:"id"`
			Username string  `json:"username"`
			Nickname string  `json:"nickname"`
			FaceURL  *string `json:"face_url"`
			SelfInfo *string `json:"self_info"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &userResp)
	wantFaceURL := cfg.CDNBaseURL + imgResp.Data.ImagePath
	if userResp.Data.ID != user1ID || userResp.Data.Nickname != "NickOneUpdated" || userResp.Data.FaceURL == nil || *userResp.Data.FaceURL != wantFaceURL {
		t.Fatalf("GET /api/user mismatch: %+v", userResp)
	}

	// 7. Applications & Secrets
	w = doJSON(http.MethodPost, "/api/application", map[string]string{
		"name":          "AppOne",
		"description":   "Test OIDC App",
		"homepage_url":  "https://app.example.com",
		"redirect_uris": "https://app.example.com/callback",
		"icon_id":       imgResp.Data.ImageID,
	}, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/application failed: %d %s", w.Code, w.Body.String())
	}

	w = doJSON(http.MethodGet, "/api/application", nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/application failed: %d %s", w.Code, w.Body.String())
	}
	var appListResp struct {
		Code int `json:"code"`
		Data struct {
			Applications []struct {
				ID          string  `json:"id"`
				Name        string  `json:"name"`
				IconURL     *string `json:"icon_url"`
				Description string  `json:"description"`
			} `json:"applications"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &appListResp)
	if len(appListResp.Data.Applications) != 1 || appListResp.Data.Applications[0].Name != "AppOne" {
		t.Fatalf("GET /api/application unexpected: %+v", appListResp)
	}
	appID := appListResp.Data.Applications[0].ID

	// User2 forbidden on User1's app
	w = doJSON(http.MethodGet, "/api/application/"+appID, nil, cookie2)
	assertErrorCode(t, w, http.StatusForbidden, 403)

	// Create secret
	w = doJSON(http.MethodPost, "/api/application/"+appID+"/secrets", nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("POST secret failed: %d %s", w.Code, w.Body.String())
	}
	var createSecResp struct {
		Code int `json:"code"`
		Data struct {
			ApplicationSecret struct {
				ID        int32  `json:"id"`
				Secret    string `json:"secret"`
				CreatedAt string `json:"created_at"`
			} `json:"application_secret"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &createSecResp)
	rawSecret := createSecResp.Data.ApplicationSecret.Secret
	if len(rawSecret) != 36 {
		t.Fatalf("unexpected secret: %q", rawSecret)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", createSecResp.Data.ApplicationSecret.CreatedAt); err != nil {
		t.Fatalf("unexpected created_at format: %q", createSecResp.Data.ApplicationSecret.CreatedAt)
	}

	// List secrets & single app return masked secret
	w = doJSON(http.MethodGet, "/api/application/"+appID+"/secrets", nil, cookie1)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), rawSecret[:8]+strings.Repeat("*", 27)) {
		t.Fatalf("GET secrets mask mismatch: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/application/"+appID, nil, cookie1)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), rawSecret[:8]+strings.Repeat("*", 27)) {
		t.Fatalf("GET single app mismatch: %d %s", w.Code, w.Body.String())
	}

	// 8. OIDC Discovery + JWKS + Authorize + Token + UserInfo
	w = doJSON(http.MethodGet, "/.well-known/openid-configuration", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"issuer":"`+cfg.FrontendIssuer+`"`) {
		t.Fatalf("openid-configuration unexpected: %d %s", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/.well-known/jwks.json", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("jwks failed: %d %s", w.Code, w.Body.String())
	}
	var jwksResp struct {
		Keys []map[string]string `json:"keys"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &jwksResp)
	if len(jwksResp.Keys) != 1 || jwksResp.Keys[0]["alg"] != "RS256" {
		t.Fatalf("unexpected jwks: %+v", jwksResp)
	}

	// Authorize error cases
	w = doJSON(http.MethodGet, "/api/oidc/authorize?response_type=token&client_id="+appID+"&redirect_uri=https://app.example.com/callback&scope=openid", nil)
	if w.Code != http.StatusBadRequest || w.Body.String() != "unsupported_response_type" {
		t.Fatalf("authorize bad response_type: %d %q", w.Code, w.Body.String())
	}
	w = doJSON(http.MethodGet, "/api/oidc/authorize?response_type=code&client_id="+appID+"&redirect_uri=https://evil.example.com/cb&scope=openid", nil)
	if w.Code != http.StatusBadRequest || w.Body.String() != "invalid_redirect_uri" {
		t.Fatalf("authorize bad redirect_uri: %d %q", w.Code, w.Body.String())
	}

	// Authorize success (relies on user id=1 existing in staging)
	var userOne model.User
	if err := db.Where("id = ?", 1).First(&userOne).Error; err == nil {
		authURL := fmt.Sprintf("/api/oidc/authorize?response_type=code&client_id=%s&redirect_uri=%s&scope=%s&state=st123",
			url.QueryEscape(appID),
			url.QueryEscape("https://app.example.com/callback"),
			url.QueryEscape("openid profile"),
		)
		w = doJSON(http.MethodGet, authURL, nil)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("authorize expected 303, got %d %s", w.Code, w.Body.String())
		}
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("parse Location: %v", err)
		}
		code := loc.Query().Get("code")
		if code == "" || loc.Query().Get("state") != "st123" {
			t.Fatalf("unexpected redirect location: %s", loc.String())
		}

		postForm := func(vals url.Values) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/api/oidc/token", strings.NewReader(vals.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			return rec
		}

		// Wrong client_secret must roll back so code stays usable
		w = postForm(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.com/callback"},
			"client_id":     {appID},
			"client_secret": {"wrong-secret"},
		})
		assertErrorCode(t, w, http.StatusBadRequest, 110)

		// Valid exchange
		w = postForm(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.com/callback"},
			"client_id":     {appID},
			"client_secret": {rawSecret},
		})
		if w.Code != http.StatusOK {
			t.Fatalf("POST /api/oidc/token failed: %d %s", w.Code, w.Body.String())
		}
		var tokResp struct {
			AccessToken  string `json:"access_token"`
			IDToken      string `json:"id_token"`
			TokenType    string `json:"token_type"`
			ExpiresIn    int64  `json:"expires_in"`
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &tokResp)
		if tokResp.TokenType != "Bearer" || tokResp.ExpiresIn != 3600 || tokResp.AccessToken == "" || tokResp.IDToken == "" {
			t.Fatalf("unexpected token response: %+v", tokResp)
		}

		// Verify id_token using public key reconstructed from JWKS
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
			t.Fatalf("id_token verification against JWKS failed: %v", err)
		}

		// Single-use code cannot be reused (code 109)
		w = postForm(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.com/callback"},
			"client_id":     {appID},
			"client_secret": {rawSecret},
		})
		assertErrorCode(t, w, http.StatusBadRequest, 109)

		// UserInfo without Bearer -> 401 (111)
		w = doJSON(http.MethodGet, "/api/oidc/userinfo", nil)
		assertErrorCode(t, w, http.StatusUnauthorized, 111)

		// UserInfo with valid Bearer -> 200
		req := httptest.NewRequest(http.MethodGet, "/api/oidc/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
		w = httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"sub":1`) {
			t.Fatalf("userinfo unexpected: %d %s", w.Code, w.Body.String())
		}
	}

	// 9. Logout clears cookie domain + destroys Redis session
	w = doJSON(http.MethodPost, "/api/auth/logout", nil, cookie1)
	if w.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", w.Code, w.Body.String())
	}
	setCookie := w.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, "Domain="+cfg.RootDomain) || !strings.Contains(setCookie, "Max-Age=0") {
		t.Fatalf("unexpected logout Set-Cookie: %q", setCookie)
	}

	// Old session is now rejected by both HTTP and gRPC
	w = doJSON(http.MethodGet, "/api/user", nil, cookie1)
	assertErrorCode(t, w, http.StatusUnauthorized, 106)
	_, err = grpcClient.GetUserIdByCookie(context.Background(), &pb.GetUserIdByCookieRequest{Cookie: cookie1.Value})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected gRPC Internal after logout, got %v", err)
	}

	// Suppress unused warning for user2ID
	_ = user2ID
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
