package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

const (
	oidcAccessTokenTTL  = time.Hour
	oidcRefreshTokenTTL = 30 * 24 * time.Hour
	oidcAuthCodeTTL     = 10 * time.Minute
)

func (s *Server) backendBaseURL(c *gin.Context) string {
	if s.Cfg.BackendOrigin != "" {
		return s.Cfg.BackendOrigin
	}
	scheme := "http"
	if proto := c.GetHeader("X-Forwarded-Proto"); proto != "" {
		scheme = strings.Split(proto, ",")[0]
	} else if c.Request.TLS != nil || s.Cfg.FrontendSecure {
		scheme = "https"
	}
	host := c.GetHeader("X-Forwarded-Host")
	if host == "" {
		host = c.Request.Host
	}
	if host == "" {
		return strings.TrimRight(s.Cfg.FrontendIssuer, "/")
	}
	return strings.TrimSpace(scheme) + "://" + strings.TrimSpace(host)
}

func (s *Server) JWKS(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"keys": []map[string]string{s.OIDCKeys.JWK()},
	})
}

func (s *Server) OpenIDConfiguration(c *gin.Context) {
	base := s.backendBaseURL(c)
	c.JSON(http.StatusOK, gin.H{
		"issuer":                                base,
		"authorization_endpoint":                base + "/api/oidc/authorize",
		"token_endpoint":                        base + "/api/oidc/token",
		"userinfo_endpoint":                     base + "/api/oidc/userinfo",
		"jwks_uri":                              base + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
	})
}

// GetOIDCClient returns public metadata for the consent screen (accessible to any logged-in user).
func (s *Server) GetOIDCClient(c *gin.Context) {
	clientID := c.Param("client_id")
	var app model.Application
	err := s.DB.Preload("Icon").Where("id = ?", clientID).First(&app).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrInvalidClient)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var iconURL *string
	if app.Icon != nil {
		u := s.Cfg.CDNBaseURL + app.Icon.Path
		iconURL = &u
	}
	errx.OK(c, gin.H{
		"id":           app.ID,
		"name":         app.Name,
		"icon_url":     iconURL,
		"description":  app.Description,
		"homepage_url": app.HomepageURL,
	})
}

type oidcAuthorizeInput struct {
	ResponseType        string `json:"response_type"`
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	Scope               string `json:"scope"`
	State               string `json:"state"`
	Nonce               string `json:"nonce"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
}

func (s *Server) validateAuthorizeInput(in oidcAuthorizeInput) (*model.Application, string) {
	if in.ResponseType != "code" {
		return nil, "unsupported_response_type"
	}
	if in.ClientID == "" {
		return nil, "invalid_client"
	}
	if in.CodeChallenge != "" && in.CodeChallengeMethod != "" && !strings.EqualFold(in.CodeChallengeMethod, "S256") && !strings.EqualFold(in.CodeChallengeMethod, "plain") {
		return nil, "invalid_request"
	}

	var app model.Application
	err := s.DB.Where("id = ?", in.ClientID).First(&app).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, "invalid_client"
	}
	if err != nil {
		return nil, "server_error"
	}

	var allowedURIs []string
	if err := json.Unmarshal([]byte(app.RedirectURIs), &allowedURIs); err != nil {
		return nil, "server_error"
	}
	matched := false
	for _, u := range allowedURIs {
		if u == in.RedirectURI {
			matched = true
			break
		}
	}
	if !matched {
		return nil, "invalid_redirect_uri"
	}
	return &app, ""
}

// OIDCAuthorize handles standard GET /api/oidc/authorize browser redirects:
// 1) Unauthenticated -> 302 to frontend /auth/login preserving query params
// 2) Authenticated + previously granted scopes -> silent 302 back to redirect_uri with code
// 3) Authenticated + needs consent -> 302 to frontend /oidc/consent preserving query params
func (s *Server) OIDCAuthorize(c *gin.Context) {
	in := oidcAuthorizeInput{
		ResponseType:        c.Query("response_type"),
		ClientID:            c.Query("client_id"),
		RedirectURI:         c.Query("redirect_uri"),
		Scope:               c.Query("scope"),
		State:               c.Query("state"),
		Nonce:               c.Query("nonce"),
		CodeChallenge:       c.Query("code_challenge"),
		CodeChallengeMethod: c.Query("code_challenge_method"),
	}
	app, errCode := s.validateAuthorizeInput(in)
	if errCode != "" {
		status := http.StatusBadRequest
		if errCode == "server_error" {
			status = http.StatusInternalServerError
		}
		c.String(status, errCode)
		return
	}

	rawQuery := c.Request.URL.RawQuery
	userID, loggedIn := s.optionalSessionUserID(c)
	if !loggedIn {
		c.Redirect(http.StatusFound, s.Cfg.FrontendOrigin+"/auth/login?"+rawQuery)
		return
	}

	// If user already granted covering scopes for this app, skip consent silently.
	requestedScopes := normalizeScopeList(in.Scope)
	if s.hasCoveringGrant(userID, app.ID, requestedScopes) {
		redirectTo, err := s.issueAuthorizationCode(userID, app.ID, in)
		if err != nil {
			c.String(http.StatusInternalServerError, "server_error")
			return
		}
		s.recordAudit(c, auditEntry{
			UserID:    userID,
			EventType: "oidc.authorize",
			Status:    "success",
			Method:    "oidc_silent",
			AppID:     app.ID,
			AppName:   app.Name,
			Detail:    strings.Join(requestedScopes, " "),
		})
		c.Redirect(http.StatusFound, redirectTo)
		return
	}

	c.Redirect(http.StatusFound, s.Cfg.FrontendOrigin+"/oidc/consent?"+rawQuery)
}

// OIDCAuthorizeConfirm handles POST /api/oidc/authorize from the frontend Consent screen.
func (s *Server) OIDCAuthorizeConfirm(c *gin.Context) {
	userID := currentUserID(c)

	var in oidcAuthorizeInput
	if err := c.ShouldBindJSON(&in); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	app, errCode := s.validateAuthorizeInput(in)
	if errCode != "" {
		switch errCode {
		case "invalid_client":
			errx.Fail(c, errx.ErrInvalidClient)
		case "server_error":
			errx.Fail(c, errx.DatabaseError(errors.New(errCode)))
		default:
			errx.Fail(c, errx.ValidationError(errCode))
		}
		return
	}

	if err := s.upsertAccessGrant(userID, app.ID, normalizeScopeList(in.Scope)); err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	redirectTo, err := s.issueAuthorizationCode(userID, app.ID, in)
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "oidc.authorize",
		Status:    "success",
		Method:    "oidc_consent",
		AppID:     app.ID,
		AppName:   app.Name,
		Detail:    strings.Join(normalizeScopeList(in.Scope), " "),
	})
	errx.OK(c, gin.H{"redirect_to": redirectTo})
}

func (s *Server) issueAuthorizationCode(userID int32, appID string, in oidcAuthorizeInput) (string, error) {
	scopesJSON, _ := json.Marshal(normalizeScopeList(in.Scope))

	var challengePtr, methodPtr, noncePtr *string
	if in.CodeChallenge != "" {
		ch := in.CodeChallenge
		challengePtr = &ch
		m := in.CodeChallengeMethod
		if m == "" {
			m = "plain"
		}
		methodPtr = &m
	}
	if in.Nonce != "" {
		n := in.Nonce
		noncePtr = &n
	}

	code := uuid.NewString()
	now := time.Now().UTC()
	authCode := model.AuthorizationCode{
		Code:                code,
		ApplicationID:       appID,
		UserID:              userID,
		Scopes:              string(scopesJSON),
		RedirectURI:         in.RedirectURI,
		CodeChallenge:       challengePtr,
		CodeChallengeMethod: methodPtr,
		Nonce:               noncePtr,
		ExpiresAt:           now.Add(oidcAuthCodeTTL),
		CreatedAt:           now,
	}
	if err := s.DB.Create(&authCode).Error; err != nil {
		return "", err
	}

	target, err := url.Parse(in.RedirectURI)
	if err != nil {
		return "", err
	}
	q := target.Query()
	q.Set("code", code)
	if in.State != "" {
		q.Set("state", in.State)
	}
	target.RawQuery = q.Encode()
	return target.String(), nil
}

func (s *Server) hasCoveringGrant(userID int32, appID string, requested []string) bool {
	var grant model.ApplicationAccessGrant
	if err := s.DB.Where("user_id = ? AND app_id = ?", userID, appID).First(&grant).Error; err != nil {
		return false
	}
	grantedSet := make(map[string]struct{})
	for _, sc := range normalizeScopeList(grant.Scopes) {
		grantedSet[sc] = struct{}{}
	}
	for _, req := range requested {
		if _, ok := grantedSet[req]; !ok {
			return false
		}
	}
	return true
}

func (s *Server) upsertAccessGrant(userID int32, appID string, requested []string) error {
	now := time.Now().UTC()
	var grant model.ApplicationAccessGrant
	err := s.DB.Where("user_id = ? AND app_id = ?", userID, appID).First(&grant).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return s.DB.Create(&model.ApplicationAccessGrant{
			AppID:     appID,
			UserID:    userID,
			Scopes:    strings.Join(requested, " "),
			CreatedAt: now,
			UpdatedAt: now,
		}).Error
	}
	if err != nil {
		return err
	}

	merged := make(map[string]struct{})
	for _, sc := range normalizeScopeList(grant.Scopes) {
		merged[sc] = struct{}{}
	}
	for _, sc := range requested {
		merged[sc] = struct{}{}
	}
	all := make([]string, 0, len(merged))
	for sc := range merged {
		all = append(all, sc)
	}
	sort.Strings(all)

	return s.DB.Model(&grant).Updates(map[string]any{
		"scopes":     strings.Join(all, " "),
		"updated_at": now,
	}).Error
}

func normalizeScopeList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{"openid"}
	}
	// Accept JSON array too for backwards compatibility with previously stored rows.
	var arr []string
	if strings.HasPrefix(raw, "[") && json.Unmarshal([]byte(raw), &arr) == nil {
		return dedupeScopes(arr)
	}
	return dedupeScopes(strings.Fields(raw))
}

func dedupeScopes(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{"openid"}
	}
	sort.Strings(out)
	return out
}

func (s *Server) OIDCToken(c *gin.Context) {
	grantType := c.PostForm("grant_type")
	clientID, clientSecret := extractClientCredentials(c)

	switch grantType {
	case "authorization_code":
		s.handleAuthCodeTokenExchange(c, clientID, clientSecret)
	case "refresh_token":
		s.handleRefreshTokenExchange(c, clientID, clientSecret)
	default:
		errx.Fail(c, errx.ErrInvalidGrant)
	}
}

func extractClientCredentials(c *gin.Context) (clientID, clientSecret string) {
	if id, sec, ok := c.Request.BasicAuth(); ok {
		// RFC 6749 §2.3.1: Basic auth components may be form-URL-encoded.
		if uID, err := url.QueryUnescape(id); err == nil {
			id = uID
		}
		if uSec, err := url.QueryUnescape(sec); err == nil {
			sec = uSec
		}
		return id, sec
	}
	return c.PostForm("client_id"), c.PostForm("client_secret")
}

func (s *Server) verifyClientSecret(tx *gorm.DB, appID, clientSecret string) (bool, error) {
	var count int64
	err := tx.Model(&model.ApplicationSecret{}).
		Where("app_id = ? AND secret = ?", appID, clientSecret).
		Count(&count).Error
	return count > 0, err
}

func (s *Server) handleAuthCodeTokenExchange(c *gin.Context, clientID, clientSecret string) {
	code := c.PostForm("code")
	redirectURI := c.PostForm("redirect_uri")
	codeVerifier := c.PostForm("code_verifier")
	issuer := s.backendBaseURL(c)

	var resp gin.H
	var appErr *errx.AppError

	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		var authCode model.AuthorizationCode
		err := tx.Where("code = ?", code).First(&authCode).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			appErr = errx.ErrInvalidGrant
			return err
		}
		if err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		now := time.Now().UTC()
		if authCode.ExpiresAt.Before(now) {
			appErr = errx.ErrInvalidGrant
			return errors.New("expired code")
		}

		var app model.Application
		err = tx.Where("id = ?", authCode.ApplicationID).First(&app).Error
		if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && app.ID != clientID) {
			appErr = errx.ErrInvalidClient
			return errors.New("invalid client")
		}
		if err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		if authCode.RedirectURI != redirectURI {
			appErr = errx.ErrInvalidGrant
			return errors.New("redirect_uri mismatch")
		}

		hasPKCE := authCode.CodeChallenge != nil && *authCode.CodeChallenge != ""
		if hasPKCE {
			method := "plain"
			if authCode.CodeChallengeMethod != nil {
				method = *authCode.CodeChallengeMethod
			}
			if !crypto.VerifyPKCE(codeVerifier, *authCode.CodeChallenge, method) {
				appErr = errx.ErrInvalidGrant
				return errors.New("pkce verification failed")
			}
		}

		if clientSecret != "" {
			ok, err := s.verifyClientSecret(tx, app.ID, clientSecret)
			if err != nil {
				appErr = errx.DatabaseError(err)
				return err
			}
			if !ok {
				appErr = errx.ErrInvalidClient
				return errors.New("invalid client secret")
			}
		} else if !hasPKCE {
			// Confidential clients without PKCE must present a valid client_secret.
			appErr = errx.ErrInvalidClient
			return errors.New("client secret required")
		}

		if err := tx.Delete(&model.AuthorizationCode{}, "code = ?", authCode.Code).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		var user model.User
		if err := tx.Where("id = ?", authCode.UserID).First(&user).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		nonce := ""
		if authCode.Nonce != nil {
			nonce = *authCode.Nonce
		}
		out, mintErr := s.mintOIDCTokens(tx, issuer, app.ID, user.ID, authCode.Scopes, nonce, now)
		if mintErr != nil {
			appErr = mintErr
			return mintErr
		}
		resp = out
		return nil
	})

	if txErr != nil {
		if appErr != nil {
			errx.Fail(c, appErr)
		} else {
			errx.Fail(c, errx.DatabaseError(txErr))
		}
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) handleRefreshTokenExchange(c *gin.Context, clientID, clientSecret string) {
	refreshToken := c.PostForm("refresh_token")
	if refreshToken == "" {
		errx.Fail(c, errx.ErrInvalidGrant)
		return
	}
	issuer := s.backendBaseURL(c)

	var resp gin.H
	var appErr *errx.AppError

	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		var tok model.Token
		err := tx.Where("refresh_token = ?", refreshToken).First(&tok).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			appErr = errx.ErrInvalidGrant
			return err
		}
		if err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		now := time.Now().UTC()
		refreshExpiry := tok.CreatedAt.Add(oidcRefreshTokenTTL)
		if tok.RefreshExpiresAt != nil {
			refreshExpiry = *tok.RefreshExpiresAt
		}
		if refreshExpiry.Before(now) {
			appErr = errx.ErrInvalidGrant
			return errors.New("refresh token expired")
		}

		if clientID != "" && tok.ApplicationID != clientID {
			appErr = errx.ErrInvalidClient
			return errors.New("client mismatch")
		}

		if clientSecret != "" {
			ok, err := s.verifyClientSecret(tx, tok.ApplicationID, clientSecret)
			if err != nil {
				appErr = errx.DatabaseError(err)
				return err
			}
			if !ok {
				appErr = errx.ErrInvalidClient
				return errors.New("invalid client secret")
			}
		}

		if err := tx.Delete(&model.Token{}, "id = ?", tok.ID).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		out, mintErr := s.mintOIDCTokens(tx, issuer, tok.ApplicationID, tok.UserID, tok.Scopes, "", now)
		if mintErr != nil {
			appErr = mintErr
			return mintErr
		}
		resp = out
		return nil
	})

	if txErr != nil {
		if appErr != nil {
			errx.Fail(c, appErr)
		} else {
			errx.Fail(c, errx.DatabaseError(txErr))
		}
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) mintOIDCTokens(tx *gorm.DB, issuer, appID string, userID int32, scopes, nonce string, now time.Time) (gin.H, *errx.AppError) {
	accessToken := uuid.NewString()
	refreshToken := uuid.NewString()
	expiresAt := now.Add(oidcAccessTokenTTL)
	refreshExpiresAt := now.Add(oidcRefreshTokenTTL)

	scopesVal := scopes
	if !json.Valid([]byte(scopesVal)) {
		b, _ := json.Marshal(normalizeScopeList(scopesVal))
		scopesVal = string(b)
	}

	tok := model.Token{
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		UserID:           userID,
		ApplicationID:    appID,
		Scopes:           scopesVal,
		ExpiresAt:        expiresAt,
		RefreshExpiresAt: &refreshExpiresAt,
		CreatedAt:        now,
	}
	if err := tx.Create(&tok).Error; err != nil {
		return nil, errx.DatabaseError(err)
	}

	idToken, err := s.OIDCKeys.SignIDToken(
		issuer,
		strconv.Itoa(int(userID)),
		appID,
		nonce,
		now,
		expiresAt,
	)
	if err != nil {
		return nil, errx.JwtError(err)
	}

	return gin.H{
		"access_token":  accessToken,
		"id_token":      idToken,
		"token_type":    "Bearer",
		"expires_in":    int64(oidcAccessTokenTTL.Seconds()),
		"refresh_token": refreshToken,
	}, nil
}

func (s *Server) OIDCUserInfo(c *gin.Context) {
	authHeader := c.GetHeader("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		errx.Fail(c, errx.ErrInvalidToken)
		return
	}
	accessToken := authHeader[len("Bearer "):]

	var tok model.Token
	err := s.DB.Where("access_token = ?", accessToken).First(&tok).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrInvalidToken)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if tok.ExpiresAt.Before(time.Now().UTC()) {
		errx.Fail(c, errx.ErrInvalidToken)
		return
	}

	var user model.User
	err = s.DB.Preload("Face").Where("id = ?", tok.UserID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var picture *string
	if user.Face != nil {
		u := s.Cfg.CDNBaseURL + user.Face.Path
		picture = &u
	}

	c.JSON(http.StatusOK, gin.H{
		"sub":                strconv.Itoa(int(user.ID)),
		"preferred_username": user.Username,
		"name":               user.Username,
		"nickname":           user.Nickname,
		"email":              user.Email,
		"picture":            picture,
	})
}
