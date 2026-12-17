package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

func (s *Server) JWKS(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"keys": []map[string]string{s.OIDCKeys.JWK()},
	})
}

func (s *Server) OpenIDConfiguration(c *gin.Context) {
	issuer := s.Cfg.FrontendIssuer
	c.JSON(http.StatusOK, gin.H{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "api/oidc/authorize",
		"token_endpoint":                        issuer + "api/oidc/token",
		"userinfo_endpoint":                     issuer + "api/oidc/userinfo",
		"jwks_uri":                              issuer + ".well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
	})
}

func (s *Server) OIDCAuthorize(c *gin.Context) {
	responseType := c.Query("response_type")
	clientID := c.Query("client_id")
	redirectURI := c.Query("redirect_uri")
	scope := c.Query("scope")
	state := c.Query("state")

	if responseType != "code" {
		c.String(http.StatusBadRequest, "unsupported_response_type")
		return
	}

	var app model.Application
	err := s.DB.Where("id = ?", clientID).First(&app).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		c.String(http.StatusBadRequest, "invalid_client")
		return
	}
	if err != nil {
		c.String(http.StatusInternalServerError, "Database error")
		return
	}

	var allowedURIs []string
	if err := json.Unmarshal([]byte(app.RedirectURIs), &allowedURIs); err != nil {
		c.String(http.StatusInternalServerError, "invalid application redirect_uris")
		return
	}
	matched := false
	for _, u := range allowedURIs {
		if u == redirectURI {
			matched = true
			break
		}
	}
	if !matched {
		c.String(http.StatusBadRequest, "invalid_redirect_uri")
		return
	}

	// TODO(oidc): 1:1 port of Rust sso-rs; replace hardcoded user_id with authenticated session user in a follow-up PR.
	const userID int32 = 1

	// Ensure scopes satisfies MariaDB's CHECK (json_valid(scopes)) constraint.
	scopesValue := scope
	if !json.Valid([]byte(scopesValue)) {
		b, _ := json.Marshal(scope)
		scopesValue = string(b)
	}

	code := uuid.NewString()
	now := time.Now().UTC()
	authCode := model.AuthorizationCode{
		Code:          code,
		ApplicationID: app.ID,
		UserID:        userID,
		Scopes:        scopesValue,
		RedirectURI:   redirectURI,
		ExpiresAt:     now.Add(10 * time.Minute),
		CreatedAt:     now,
	}
	if err := s.DB.Create(&authCode).Error; err != nil {
		c.String(http.StatusInternalServerError, "Database error")
		return
	}

	target, err := url.Parse(redirectURI)
	if err != nil {
		c.String(http.StatusInternalServerError, "invalid redirect_uri format")
		return
	}
	q := target.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	target.RawQuery = q.Encode()

	c.Redirect(http.StatusSeeOther, target.String())
}

func (s *Server) OIDCToken(c *gin.Context) {
	grantType := c.PostForm("grant_type")
	code := c.PostForm("code")
	redirectURI := c.PostForm("redirect_uri")
	clientID := c.PostForm("client_id")
	clientSecret := c.PostForm("client_secret")

	if grantType != "authorization_code" {
		errx.Fail(c, errx.ErrInvalidGrant)
		return
	}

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

		if err := tx.Delete(&model.AuthorizationCode{}, "code = ?", authCode.Code).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		// TODO(oidc): 1:1 port of Rust sso-rs checking first secret; match any secret for app in a follow-up PR.
		var secret model.ApplicationSecret
		err = tx.Where("app_id = ?", app.ID).First(&secret).Error
		if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && secret.Secret != clientSecret) {
			appErr = errx.ErrInvalidClient
			return errors.New("invalid client secret")
		}
		if err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		var user model.User
		if err := tx.Where("id = ?", authCode.UserID).First(&user).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		accessToken := uuid.NewString()
		refreshToken := uuid.NewString()
		const expiresIn int64 = 3600
		expiresAt := now.Add(time.Duration(expiresIn) * time.Second)

		tok := model.Token{
			AccessToken:   accessToken,
			RefreshToken:  refreshToken,
			UserID:        authCode.UserID,
			ApplicationID: app.ID,
			Scopes:        authCode.Scopes,
			ExpiresAt:     expiresAt,
			CreatedAt:     now,
		}
		if err := tx.Create(&tok).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		idToken, err := s.OIDCKeys.SignIDToken(
			s.Cfg.FrontendIssuer,
			strconv.Itoa(int(user.ID)),
			app.ID,
			now,
			expiresAt,
		)
		if err != nil {
			appErr = errx.JwtError(err)
			return err
		}

		resp = gin.H{
			"access_token":  accessToken,
			"id_token":      idToken,
			"token_type":    "Bearer",
			"expires_in":    expiresIn,
			"refresh_token": refreshToken,
		}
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
	err = s.DB.Where("id = ?", tok.UserID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"sub":     user.ID,
		"name":    user.Username,
		"email":   user.Email,
		"picture": user.FaceID,
	})
}
