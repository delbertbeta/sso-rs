package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

const (
	apiScopeAppsRead  = "apps:read"
	apiScopeAppsWrite = "apps:write"
)

var validAPIKeyScopes = map[string]struct{}{
	apiScopeAppsRead:  {},
	apiScopeAppsWrite: {},
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hashAPIKeySecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func normalizeAPIKeyScopes(scopes []string) ([]string, *errx.AppError) {
	if len(scopes) == 0 {
		return nil, errx.ValidationError("scopes: at least one scope is required")
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		sc := strings.TrimSpace(raw)
		if _, ok := validAPIKeyScopes[sc]; !ok {
			return nil, errx.ValidationError("scopes: unsupported scope " + sc)
		}
		if _, dup := seen[sc]; !dup {
			seen[sc] = struct{}{}
			out = append(out, sc)
		}
	}
	sort.Strings(out)
	return out, nil
}

func hasAPIKeyScope(grantedRaw string, required string) bool {
	for _, sc := range strings.Fields(grantedRaw) {
		if sc == required {
			return true
		}
		if required == apiScopeAppsRead && sc == apiScopeAppsWrite {
			return true
		}
	}
	return false
}

func apiKeyStatus(k model.UserAPIKey, now time.Time) string {
	if k.RevokedAt != nil {
		return "revoked"
	}
	if k.ExpiresAt != nil && k.ExpiresAt.Before(now) {
		return "expired"
	}
	return "active"
}

type userAPIKeyItem struct {
	ID         int32    `json:"id"`
	Name       string   `json:"name"`
	AccessKey  string   `json:"access_key"`
	SecretKey  string   `json:"secret_key,omitempty"`
	Scopes     []string `json:"scopes"`
	Status     string   `json:"status"`
	ExpiresAt  *string  `json:"expires_at"`
	LastUsedAt *string  `json:"last_used_at"`
	RevokedAt  *string  `json:"revoked_at"`
	CreatedAt  string   `json:"created_at"`
}

func formatAPIKeyItem(k model.UserAPIKey, plainSecret string, now time.Time) userAPIKeyItem {
	var expiresAt, lastUsedAt, revokedAt *string
	if k.ExpiresAt != nil {
		s := k.ExpiresAt.UTC().Format(time.RFC3339)
		expiresAt = &s
	}
	if k.LastUsedAt != nil {
		s := k.LastUsedAt.UTC().Format(time.RFC3339)
		lastUsedAt = &s
	}
	if k.RevokedAt != nil {
		s := k.RevokedAt.UTC().Format(time.RFC3339)
		revokedAt = &s
	}
	return userAPIKeyItem{
		ID:         k.ID,
		Name:       k.Name,
		AccessKey:  k.AccessKey,
		SecretKey:  plainSecret,
		Scopes:     strings.Fields(k.Scopes),
		Status:     apiKeyStatus(k, now),
		ExpiresAt:  expiresAt,
		LastUsedAt: lastUsedAt,
		RevokedAt:  revokedAt,
		CreatedAt:  k.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func (s *Server) GetUserAPIKeys(c *gin.Context) {
	userID := currentUserID(c)

	var keys []model.UserAPIKey
	if err := s.DB.Where("user_id = ?", userID).
		Order("created_at DESC, id DESC").
		Find(&keys).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	now := time.Now().UTC()
	items := make([]userAPIKeyItem, 0, len(keys))
	for _, k := range keys {
		items = append(items, formatAPIKeyItem(k, "", now))
	}
	errx.OK(c, gin.H{"api_keys": items})
}

type createAPIKeyParams struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days"`
}

func (s *Server) CreateUserAPIKey(c *gin.Context) {
	userID := currentUserID(c)

	var params createAPIKeyParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}

	name := strings.TrimSpace(params.Name)
	if n := runeLen(name); n < 1 || n > 64 || hasControlChar(name) {
		errx.Fail(c, errx.ValidationError("name: length must be between 1 and 64"))
		return
	}
	scopes, verr := normalizeAPIKeyScopes(params.Scopes)
	if verr != nil {
		errx.Fail(c, verr)
		return
	}

	now := time.Now().UTC()
	var expiresAt *time.Time
	if params.ExpiresInDays != nil {
		if *params.ExpiresInDays < 1 || *params.ExpiresInDays > 3650 {
			errx.Fail(c, errx.ValidationError("expires_in_days: must be between 1 and 3650"))
			return
		}
		t := now.Add(time.Duration(*params.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}

	akSuffix, err := randomHex(16)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	skSuffix, err := randomHex(32)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	accessKey := "ak_" + akSuffix
	secretKey := "sk_" + skSuffix

	rec := model.UserAPIKey{
		UserID:     userID,
		Name:       name,
		AccessKey:  accessKey,
		SecretHash: hashAPIKeySecret(secretKey),
		Scopes:     strings.Join(scopes, " "),
		ExpiresAt:  expiresAt,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := s.DB.Create(&rec).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "api_key.create",
		Status:    "success",
		Method:    "session",
		Detail:    name + " (" + accessKey[:11] + "...)",
	})
	errx.OK(c, gin.H{"api_key": formatAPIKeyItem(rec, secretKey, now)})
}

func (s *Server) RevokeUserAPIKey(c *gin.Context) {
	userID := currentUserID(c)
	keyID, err := strconv.Atoi(c.Param("id"))
	if err != nil || keyID <= 0 {
		errx.Fail(c, errx.ErrNotFound)
		return
	}

	var rec model.UserAPIKey
	err = s.DB.Where("id = ?", keyID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if rec.UserID != userID {
		errx.Fail(c, errx.ErrPermissionDenied)
		return
	}

	now := time.Now().UTC()
	if rec.RevokedAt == nil {
		if err := s.DB.Model(&rec).Updates(map[string]any{
			"revoked_at": now,
			"updated_at": now,
		}).Error; err != nil {
			errx.Fail(c, errx.DatabaseError(err))
			return
		}
		s.recordAudit(c, auditEntry{
			UserID:    userID,
			EventType: "api_key.revoke",
			Status:    "success",
			Method:    "session",
			Detail:    rec.Name + " (" + rec.AccessKey[:min(len(rec.AccessKey), 11)] + "...)",
		})
	}
	errx.OK(c, gin.H{})
}

func extractAPIKeyCredentials(c *gin.Context) (ak, sk string) {
	if id, sec, ok := c.Request.BasicAuth(); ok && id != "" && sec != "" {
		return strings.TrimSpace(id), strings.TrimSpace(sec)
	}
	return strings.TrimSpace(c.GetHeader("X-Access-Key")), strings.TrimSpace(c.GetHeader("X-Secret-Key"))
}

func (s *Server) requireAPIKey(requiredScope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		ak, sk := extractAPIKeyCredentials(c)
		if ak == "" || sk == "" {
			errx.Fail(c, errx.ErrInvalidAPIKey)
			c.Abort()
			return
		}

		var rec model.UserAPIKey
		err := s.DB.Where("access_key = ?", ak).First(&rec).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			errx.Fail(c, errx.ErrInvalidAPIKey)
			c.Abort()
			return
		}
		if err != nil {
			errx.Fail(c, errx.DatabaseError(err))
			c.Abort()
			return
		}

		now := time.Now().UTC()
		if rec.RevokedAt != nil || (rec.ExpiresAt != nil && rec.ExpiresAt.Before(now)) {
			errx.Fail(c, errx.ErrInvalidAPIKey)
			c.Abort()
			return
		}

		gotHash := hashAPIKeySecret(sk)
		if subtle.ConstantTimeCompare([]byte(gotHash), []byte(rec.SecretHash)) != 1 {
			errx.Fail(c, errx.ErrInvalidAPIKey)
			c.Abort()
			return
		}

		if requiredScope != "" && !hasAPIKeyScope(rec.Scopes, requiredScope) {
			errx.Fail(c, errx.ErrInsufficientScope)
			c.Abort()
			return
		}

		_ = s.DB.Model(&model.UserAPIKey{}).Where("id = ?", rec.ID).Update("last_used_at", now).Error
		c.Set(userIDContextKey, rec.UserID)
		c.Next()
	}
}

type openAPIAppResponse struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	IconURL      *string  `json:"icon_url"`
	Description  string   `json:"description"`
	HomepageURL  string   `json:"homepage_url"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types"`
	CreatedAt    string   `json:"created_at"`
	UpdatedAt    string   `json:"updated_at"`
}

func (s *Server) toOpenAPIAppResponse(app model.Application) openAPIAppResponse {
	var iconURL *string
	if app.Icon != nil {
		u := s.Cfg.CDNBaseURL + app.Icon.Path
		iconURL = &u
	}
	desc := ""
	if app.Description != nil {
		desc = *app.Description
	}
	var redirectURIs []string
	if err := json.Unmarshal([]byte(app.RedirectURIs), &redirectURIs); err != nil {
		redirectURIs = []string{}
	}
	var grantTypes []string
	if err := json.Unmarshal([]byte(app.GrantTypes), &grantTypes); err != nil {
		grantTypes = []string{}
	}
	return openAPIAppResponse{
		ID:           app.ID,
		Name:         app.Name,
		IconURL:      iconURL,
		Description:  desc,
		HomepageURL:  app.HomepageURL,
		RedirectURIs: redirectURIs,
		GrantTypes:   grantTypes,
		CreatedAt:    app.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:    app.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func (s *Server) OpenAPIListApplications(c *gin.Context) {
	userID := currentUserID(c)

	var apps []model.Application
	if err := s.DB.Preload("Icon").Where("creator_id = ?", userID).Order("created_at DESC").Find(&apps).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	items := make([]openAPIAppResponse, 0, len(apps))
	for _, app := range apps {
		items = append(items, s.toOpenAPIAppResponse(app))
	}
	errx.OK(c, gin.H{"applications": items})
}

type openAPICreateAppParams struct {
	Name         *string         `json:"name"`
	Description  *string         `json:"description"`
	HomepageURL  *string         `json:"homepage_url"`
	RedirectURIs redirectURIList `json:"redirect_uris"`
	IconID       *string         `json:"icon_id"`
	CreateSecret bool            `json:"create_secret"`
}

func (s *Server) OpenAPICreateApplication(c *gin.Context) {
	userID := currentUserID(c)

	var params openAPICreateAppParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	baseParams := postApplicationParams{
		Name:         params.Name,
		Description:  params.Description,
		HomepageURL:  params.HomepageURL,
		RedirectURIs: params.RedirectURIs,
		IconID:       params.IconID,
	}
	if verr := baseParams.validate(false); verr != nil {
		errx.Fail(c, verr)
		return
	}

	var iconPtr *string
	var loadedIcon *model.Image
	if params.IconID != nil && *params.IconID != "" {
		var icon model.Image
		err := s.DB.Where("id = ?", *params.IconID).First(&icon).Error
		if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && (icon.Uploaded == nil || *icon.Uploaded != 1)) {
			errx.Fail(c, errx.ErrImageNotFound)
			return
		}
		if err != nil {
			errx.Fail(c, errx.DatabaseError(err))
			return
		}
		v := *params.IconID
		iconPtr = &v
		loadedIcon = &icon
	}

	redirectURIsJSON, _ := json.Marshal([]string(params.RedirectURIs))
	grantTypesJSON, _ := json.Marshal([]string{"authorization_code", "refresh_token"})
	now := time.Now().UTC()

	app := model.Application{
		ID:           uuid.NewString(),
		Name:         *params.Name,
		IconID:       iconPtr,
		Description:  params.Description,
		HomepageURL:  *params.HomepageURL,
		RedirectURIs: string(redirectURIsJSON),
		GrantTypes:   string(grantTypesJSON),
		CreatorID:    userID,
		CreatedAt:    now,
		UpdatedAt:    now,
		Icon:         loadedIcon,
	}

	var createdSecret *applicationSecretItem
	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&app).Error; err != nil {
			return err
		}
		if params.CreateSecret {
			sec := model.ApplicationSecret{
				AppID:     app.ID,
				CreatorID: userID,
				Secret:    uuid.NewString(),
				CreatedAt: now,
				UpdatedAt: now,
			}
			if err := tx.Create(&sec).Error; err != nil {
				return err
			}
			createdSecret = &applicationSecretItem{
				ID:        sec.ID,
				Secret:    sec.Secret,
				CreatedAt: sec.CreatedAt.UTC().Format(naiveDateTimeLayout),
			}
		}
		return nil
	})
	if txErr != nil {
		errx.Fail(c, errx.DatabaseError(txErr))
		return
	}

	resp := gin.H{"application": s.toOpenAPIAppResponse(app)}
	if createdSecret != nil {
		resp["application_secret"] = createdSecret
	}
	errx.OK(c, resp)
}

type openAPIPatchAppParams struct {
	Name         *string          `json:"name"`
	Description  *string          `json:"description"`
	HomepageURL  *string          `json:"homepage_url"`
	RedirectURIs *redirectURIList `json:"redirect_uris"`
	IconID       *string          `json:"icon_id"`
}

func (s *Server) OpenAPIPatchApplication(c *gin.Context) {
	userID := currentUserID(c)
	appID := c.Param("application_id")

	var params openAPIPatchAppParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}

	var app model.Application
	err := s.DB.Preload("Icon").Where("id = ?", appID).First(&app).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if app.CreatorID != userID {
		errx.Fail(c, errx.ErrPermissionDenied)
		return
	}

	updates := map[string]any{"updated_at": time.Now().UTC()}

	if params.Name != nil {
		if n := runeLen(*params.Name); n < 1 || n > 24 || hasControlChar(*params.Name) || hasPaddingSpace(*params.Name) {
			errx.Fail(c, errx.ValidationError("name: length must be between 1 and 24 without padding"))
			return
		}
		updates["name"] = *params.Name
	}
	if params.Description != nil {
		if *params.Description == "" {
			updates["description"] = nil
		} else {
			if n := runeLen(*params.Description); n > 250 || hasControlChar(*params.Description) || hasPaddingSpace(*params.Description) {
				errx.Fail(c, errx.ValidationError("description: length must be between 1 and 250 without padding"))
				return
			}
			updates["description"] = *params.Description
		}
	}
	if params.HomepageURL != nil {
		if !isValidURL(*params.HomepageURL) {
			errx.Fail(c, errx.ValidationError("homepage_url: invalid url"))
			return
		}
		updates["homepage_url"] = *params.HomepageURL
	}
	if params.RedirectURIs != nil {
		if len(*params.RedirectURIs) == 0 {
			errx.Fail(c, errx.ValidationError("redirect_uris: required"))
			return
		}
		for _, u := range *params.RedirectURIs {
			if !isValidURL(u) {
				errx.Fail(c, errx.ValidationError("redirect_uris: invalid url"))
				return
			}
		}
		b, _ := json.Marshal([]string(*params.RedirectURIs))
		updates["redirect_uris"] = string(b)
	}
	if params.IconID != nil {
		if *params.IconID == "" {
			updates["icon_id"] = nil
		} else {
			if runeLen(*params.IconID) != 36 || hasControlChar(*params.IconID) || hasPaddingSpace(*params.IconID) {
				errx.Fail(c, errx.ValidationError("icon_id: must be 36 valid characters"))
				return
			}
			var icon model.Image
			err := s.DB.Where("id = ?", *params.IconID).First(&icon).Error
			if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && (icon.Uploaded == nil || *icon.Uploaded != 1)) {
				errx.Fail(c, errx.ErrImageNotFound)
				return
			}
			if err != nil {
				errx.Fail(c, errx.DatabaseError(err))
				return
			}
			updates["icon_id"] = *params.IconID
		}
	}

	if err := s.DB.Model(&app).Updates(updates).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if err := s.DB.Preload("Icon").Where("id = ?", appID).First(&app).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{"application": s.toOpenAPIAppResponse(app)})
}

func (s *Server) OpenAPISpec(c *gin.Context) {
	base := s.backendBaseURL(c)
	c.JSON(http.StatusOK, gin.H{
		"openapi": "3.1.0",
		"info": gin.H{
			"title":       "PrimeSSO OpenAPI",
			"version":     "1.0.0",
			"description": "Programmatic OIDC application management authenticated with personal Access Key / Secret Key.",
		},
		"servers": []gin.H{{"url": base}},
		"components": gin.H{
			"securitySchemes": gin.H{
				"basicAuth": gin.H{
					"type":        "http",
					"scheme":      "basic",
					"description": "Use access_key as username and secret_key as password.",
				},
				"accessKeyHeader": gin.H{"type": "apiKey", "in": "header", "name": "X-Access-Key"},
				"secretKeyHeader": gin.H{"type": "apiKey", "in": "header", "name": "X-Secret-Key"},
			},
		},
		"security": []gin.H{
			{"basicAuth": []string{}},
			{"accessKeyHeader": []string{}, "secretKeyHeader": []string{}},
		},
		"paths": gin.H{
			"/api/openapi/v1/applications": gin.H{
				"get": gin.H{
					"summary":     "List applications (scope: apps:read)",
					"operationId": "listApplications",
				},
				"post": gin.H{
					"summary":     "Create an OIDC application (scope: apps:write)",
					"operationId": "createApplication",
					"requestBody": gin.H{
						"required": true,
						"content": gin.H{
							"application/json": gin.H{
								"schema": gin.H{
									"type":     "object",
									"required": []string{"name", "homepage_url", "redirect_uris"},
									"properties": gin.H{
										"name":          gin.H{"type": "string", "minLength": 1, "maxLength": 24},
										"description":   gin.H{"type": "string", "maxLength": 250},
										"homepage_url":  gin.H{"type": "string", "format": "uri"},
										"redirect_uris": gin.H{"type": "array", "items": gin.H{"type": "string", "format": "uri"}},
										"icon_id":       gin.H{"type": "string", "description": "Optional uploaded image UUID"},
										"create_secret": gin.H{"type": "boolean", "description": "Create and return an initial plaintext client secret"},
									},
								},
							},
						},
					},
				},
			},
			"/api/openapi/v1/applications/{application_id}": gin.H{
				"get":    gin.H{"summary": "Get application details and masked secrets (scope: apps:read)", "operationId": "getApplication"},
				"patch":  gin.H{"summary": "Partially update application fields (scope: apps:write)", "operationId": "patchApplication"},
				"delete": gin.H{"summary": "Delete an application and its secrets/grants (scope: apps:write)", "operationId": "deleteApplication"},
			},
			"/api/openapi/v1/applications/{application_id}/secrets": gin.H{
				"get":  gin.H{"summary": "List masked client secrets (scope: apps:read)", "operationId": "listApplicationSecrets"},
				"post": gin.H{"summary": "Create a new client secret (returns plaintext once) (scope: apps:write)", "operationId": "createApplicationSecret"},
			},
			"/api/openapi/v1/applications/{application_id}/secrets/{secret_id}": gin.H{
				"delete": gin.H{"summary": "Delete a client secret (scope: apps:write)", "operationId": "deleteApplicationSecret"},
			},
			"/api/openapi/v1/images": gin.H{
				"post": gin.H{"summary": "Request a presigned upload URL for an app icon image (scope: apps:write)", "operationId": "createImageUpload"},
			},
			"/api/openapi/v1/images/{image_id}": gin.H{
				"patch": gin.H{"summary": "Confirm an uploaded icon image (scope: apps:write)", "operationId": "confirmImageUpload"},
			},
		},
	})
}
