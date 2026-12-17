package handler

import (
	"context"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/session"
)

const userIDContextKey = "user_id"

// ObjectStore abstracts the two S3 operations used by image handlers so tests can stub S3 cleanly.
type ObjectStore interface {
	PresignPutObject(ctx context.Context, key string, expires time.Duration) (string, error)
	ObjectExists(ctx context.Context, key string) (bool, error)
}

type Server struct {
	Cfg      *config.Config
	DB       *gorm.DB
	Sessions *session.Store
	S3       ObjectStore
	OIDCKeys *crypto.OIDCKeys
	WebAuthn *webauthn.WebAuthn
}

type sessionUser struct {
	UserID int32 `json:"user_id"`
}

func NewRouter(s *Server) *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	publicOIDCCORS := cors.New(cors.Config{
		AllowAllOrigins: true,
		AllowMethods:    []string{http.MethodGet, http.MethodPost, http.MethodOptions},
		AllowHeaders:    []string{"Authorization", "Accept", "Content-Type"},
	})
	frontendCORS := cors.New(cors.Config{
		AllowOrigins:     []string{s.Cfg.FrontendOrigin},
		AllowMethods:     []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete},
		AllowHeaders:     []string{"Authorization", "Accept", "Content-Type", "X-Access-Key", "X-Secret-Key"},
		AllowCredentials: true,
	})
	r.Use(func(c *gin.Context) {
		switch c.Request.URL.Path {
		case "/.well-known/openid-configuration", "/.well-known/jwks.json", "/api/oidc/token", "/api/oidc/userinfo":
			publicOIDCCORS(c)
		default:
			frontendCORS(c)
		}
	})

	r.GET("/", func(c *gin.Context) {
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<h1>Hello, World!</h1>"))
	})

	// OIDC discovery & public endpoints
	r.GET("/.well-known/jwks.json", s.JWKS)
	r.GET("/.well-known/openid-configuration", s.OpenIDConfiguration)
	r.GET("/api/oidc/authorize", s.OIDCAuthorize)
	r.POST("/api/oidc/token", s.OIDCToken)
	r.GET("/api/oidc/userinfo", s.OIDCUserInfo)

	// Public auth, MFA step 2, passkey login & crypto endpoints
	r.GET("/api/crypto/rsa", s.GetRSAKey)
	r.POST("/api/auth/register", s.Register)
	r.POST("/api/auth/login", s.Login)
	r.POST("/api/auth/login/2fa/totp", s.LoginVerifyTOTP)
	r.POST("/api/auth/login/2fa/passkey/begin", s.Login2FAPasskeyBegin)
	r.POST("/api/auth/login/2fa/passkey/finish", s.Login2FAPasskeyFinish)
	r.POST("/api/auth/passkey/login/begin", s.PasskeyLoginBegin)
	r.POST("/api/auth/passkey/login/finish", s.PasskeyLoginFinish)
	r.POST("/api/auth/logout", s.Logout)

	// Session-authenticated endpoints
	authed := r.Group("/api", s.requireSession())
	{
		authed.GET("/user", s.GetUser)
		authed.PATCH("/user", s.PatchUser)
		authed.PATCH("/user/password", s.PatchUserPassword)

		// MFA & Passkey management
		authed.GET("/user/mfa", s.GetUserMFA)
		authed.POST("/user/mfa/totp/setup", s.SetupTOTP)
		authed.POST("/user/mfa/totp/confirm", s.ConfirmTOTP)
		authed.POST("/user/mfa/totp/recovery-codes", s.RegenerateRecoveryCodes)
		authed.DELETE("/user/mfa/totp", s.DisableTOTP)
		authed.POST("/user/mfa/passkey/register/begin", s.BeginPasskeyRegister)
		authed.POST("/user/mfa/passkey/register/finish", s.FinishPasskeyRegister)
		authed.DELETE("/user/mfa/passkey/:id", s.DeletePasskey)

		// Authorized apps, activity log & personal API keys
		authed.GET("/user/grants", s.GetUserGrants)
		authed.DELETE("/user/grants/:app_id", s.RevokeUserGrant)
		authed.GET("/user/activity", s.GetUserActivity)
		authed.GET("/user/api-keys", s.GetUserAPIKeys)
		authed.POST("/user/api-keys", s.CreateUserAPIKey)
		authed.DELETE("/user/api-keys/:id", s.RevokeUserAPIKey)

		// OIDC consent confirmation & public client metadata
		authed.GET("/oidc/client/:client_id", s.GetOIDCClient)
		authed.POST("/oidc/authorize", s.OIDCAuthorizeConfirm)

		authed.POST("/image", s.PostImage)
		authed.PATCH("/image/:image_id", s.PatchImage)

		authed.POST("/application", s.PostApplication)
		authed.GET("/application", s.GetApplications)
		authed.GET("/application/:application_id", s.GetApplication)
		authed.PATCH("/application/:application_id", s.PatchApplication)
		authed.DELETE("/application/:application_id", s.DeleteApplication)
		authed.GET("/application/:application_id/secrets", s.GetApplicationSecrets)
		authed.POST("/application/:application_id/secrets", s.CreateApplicationSecret)
		authed.DELETE("/application/:application_id/secrets/:secret_id", s.DeleteApplicationSecret)
	}

	// Programmatic OpenAPI (AK/SK authenticated) — mounted under /api/openapi/v1 so existing /api/* reverse proxy forwards it
	for _, prefix := range []string{"/api/openapi/v1", "/openapi/v1"} {
		r.GET(prefix+"/openapi.json", s.OpenAPISpec)
		openAPI := r.Group(prefix)
		{
			openAPI.GET("/applications", s.requireAPIKey(apiScopeAppsRead), s.OpenAPIListApplications)
			openAPI.POST("/applications", s.requireAPIKey(apiScopeAppsWrite), s.OpenAPICreateApplication)
			openAPI.GET("/applications/:application_id", s.requireAPIKey(apiScopeAppsRead), s.GetApplication)
			openAPI.PATCH("/applications/:application_id", s.requireAPIKey(apiScopeAppsWrite), s.OpenAPIPatchApplication)
			openAPI.DELETE("/applications/:application_id", s.requireAPIKey(apiScopeAppsWrite), s.DeleteApplication)
			openAPI.GET("/applications/:application_id/secrets", s.requireAPIKey(apiScopeAppsRead), s.GetApplicationSecrets)
			openAPI.POST("/applications/:application_id/secrets", s.requireAPIKey(apiScopeAppsWrite), s.CreateApplicationSecret)
			openAPI.DELETE("/applications/:application_id/secrets/:secret_id", s.requireAPIKey(apiScopeAppsWrite), s.DeleteApplicationSecret)
			openAPI.POST("/images", s.requireAPIKey(apiScopeAppsWrite), s.PostImage)
			openAPI.PATCH("/images/:image_id", s.requireAPIKey(apiScopeAppsWrite), s.PatchImage)
		}
	}

	return r
}

func (s *Server) optionalSessionUserID(c *gin.Context) (int32, bool) {
	ck, err := c.Request.Cookie(s.Cfg.SessionCookieKey)
	if err != nil || ck.Value == "" {
		return 0, false
	}
	sess, err := s.Sessions.Load(c.Request.Context(), ck.Value)
	if err != nil || sess == nil {
		return 0, false
	}
	var u sessionUser
	ok, err := sess.Get("user", &u)
	if err != nil || !ok {
		return 0, false
	}
	return u.UserID, true
}

func (s *Server) requireSession() gin.HandlerFunc {
	return func(c *gin.Context) {
		ck, err := c.Request.Cookie(s.Cfg.SessionCookieKey)
		if err != nil || ck.Value == "" {
			errx.Fail(c, errx.ErrLoginRequired)
			c.Abort()
			return
		}
		sess, err := s.Sessions.Load(c.Request.Context(), ck.Value)
		if err != nil {
			errx.Fail(c, errx.UnexpectedError(err))
			c.Abort()
			return
		}
		if sess == nil {
			errx.Fail(c, errx.ErrLoginRequired)
			c.Abort()
			return
		}
		var u sessionUser
		ok, err := sess.Get("user", &u)
		if err != nil || !ok {
			errx.Fail(c, errx.ErrLoginRequired)
			c.Abort()
			return
		}
		c.Set(userIDContextKey, u.UserID)
		c.Next()
	}
}

func currentUserID(c *gin.Context) int32 {
	v, _ := c.Get(userIDContextKey)
	id, _ := v.(int32)
	return id
}

// Validation helpers matching Rust `validator` + `util::validate_padding_string`.

func hasControlChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasPaddingSpace(s string) bool {
	return strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ")
}

func isValidEmail(s string) bool {
	if s == "" || hasControlChar(s) {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return false
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 || at == len(s)-1 {
		return false
	}
	domain := s[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

func isValidURL(s string) bool {
	u, err := url.ParseRequestURI(s)
	return err == nil && u.Scheme != "" && u.Host != ""
}

func runeLen(s string) int {
	return utf8.RuneCountInString(s)
}

func maskSecret(secret string) string {
	if len(secret) <= 8 {
		return secret + strings.Repeat("*", 27)
	}
	return secret[:8] + strings.Repeat("*", 27)
}
