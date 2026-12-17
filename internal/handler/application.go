package handler

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

const naiveDateTimeLayout = "2006-01-02 15:04:05"

type postApplicationParams struct {
	Name         *string `json:"name"`
	Description  *string `json:"description"`
	HomepageURL  *string `json:"homepage_url"`
	RedirectURIs *string `json:"redirect_uris"`
	IconID       *string `json:"icon_id"`
}

func (p postApplicationParams) validate() *errx.AppError {
	if p.Name == nil {
		return errx.ValidationError("name: required")
	}
	if n := runeLen(*p.Name); n < 1 || n > 24 {
		return errx.ValidationError("name: length must be between 1 and 24")
	}
	if hasControlChar(*p.Name) || hasPaddingSpace(*p.Name) {
		return errx.ValidationError("name: invalid characters or padding")
	}

	if p.Description != nil {
		if n := runeLen(*p.Description); n < 1 || n > 250 {
			return errx.ValidationError("description: length must be between 1 and 250")
		}
		if hasControlChar(*p.Description) || hasPaddingSpace(*p.Description) {
			return errx.ValidationError("description: invalid characters or padding")
		}
	}

	if p.HomepageURL == nil || !isValidURL(*p.HomepageURL) {
		return errx.ValidationError("homepage_url: invalid url")
	}
	if p.RedirectURIs == nil || !isValidURL(*p.RedirectURIs) {
		return errx.ValidationError("redirect_uris: invalid url")
	}
	if p.IconID == nil || runeLen(*p.IconID) != 36 || hasControlChar(*p.IconID) || hasPaddingSpace(*p.IconID) {
		return errx.ValidationError("icon_id: must be 36 valid characters")
	}
	return nil
}

func (s *Server) PostApplication(c *gin.Context) {
	userID := currentUserID(c)

	var params postApplicationParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	if verr := params.validate(); verr != nil {
		errx.Fail(c, verr)
		return
	}

	var icon model.Image
	err := s.DB.Where("id = ?", *params.IconID).First(&icon).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrImageNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if icon.Uploaded == nil || *icon.Uploaded != 1 {
		errx.Fail(c, errx.ErrImageNotFound)
		return
	}

	redirectURIsJSON, _ := json.Marshal([]string{*params.RedirectURIs})
	grantTypesJSON, _ := json.Marshal([]string{"authorization_code"})
	now := time.Now().UTC()

	app := model.Application{
		ID:           uuid.NewString(),
		Name:         *params.Name,
		IconID:       *params.IconID,
		Description:  params.Description,
		HomepageURL:  *params.HomepageURL,
		RedirectURIs: string(redirectURIsJSON),
		GrantTypes:   string(grantTypesJSON),
		CreatorID:    userID,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.DB.Create(&app).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{})
}

type applicationListItem struct {
	Name        string  `json:"name"`
	IconURL     *string `json:"icon_url"`
	ID          string  `json:"id"`
	Description string  `json:"description"`
	HomepageURL string  `json:"homepage_url"`
}

func (s *Server) GetApplications(c *gin.Context) {
	userID := currentUserID(c)

	var apps []model.Application
	if err := s.DB.Preload("Icon").Where("creator_id = ?", userID).Find(&apps).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	items := make([]applicationListItem, 0, len(apps))
	for _, app := range apps {
		desc := ""
		if app.Description != nil {
			desc = *app.Description
		}
		var iconURL *string
		if app.Icon != nil {
			u := s.Cfg.CDNBaseURL + app.Icon.Path
			iconURL = &u
		}
		items = append(items, applicationListItem{
			Name:        app.Name,
			IconURL:     iconURL,
			ID:          app.ID,
			Description: desc,
			HomepageURL: app.HomepageURL,
		})
	}

	errx.OK(c, gin.H{"applications": items})
}

type applicationSecretItem struct {
	Secret    string `json:"secret"`
	CreatedAt string `json:"created_at"`
	ID        int32  `json:"id"`
}

func (s *Server) GetApplication(c *gin.Context) {
	userID := currentUserID(c)
	appID := c.Param("application_id")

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

	var secrets []model.ApplicationSecret
	if err := s.DB.Where("app_id = ?", appID).Find(&secrets).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var iconURL *string
	if app.Icon != nil {
		u := s.Cfg.CDNBaseURL + app.Icon.Path
		iconURL = &u
	}

	secretItems := make([]applicationSecretItem, 0, len(secrets))
	for _, sec := range secrets {
		secretItems = append(secretItems, applicationSecretItem{
			ID:        sec.ID,
			Secret:    maskSecret(sec.Secret),
			CreatedAt: sec.CreatedAt.UTC().Format(naiveDateTimeLayout),
		})
	}

	errx.OK(c, gin.H{
		"application_secrets": secretItems,
		"name":                app.Name,
		"icon_url":            iconURL,
		"id":                  app.ID,
		"description":         app.Description,
		"homepage_url":        app.HomepageURL,
		"redirect_uris":       app.RedirectURIs,
		"grant_types":         app.GrantTypes,
	})
}

func (s *Server) GetApplicationSecrets(c *gin.Context) {
	userID := currentUserID(c)
	appID := c.Param("application_id")

	var app model.Application
	err := s.DB.Where("id = ?", appID).First(&app).Error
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

	var secrets []model.ApplicationSecret
	if err := s.DB.Where("app_id = ?", appID).Find(&secrets).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	secretItems := make([]applicationSecretItem, 0, len(secrets))
	for _, sec := range secrets {
		secretItems = append(secretItems, applicationSecretItem{
			ID:        sec.ID,
			Secret:    maskSecret(sec.Secret),
			CreatedAt: sec.CreatedAt.UTC().Format(naiveDateTimeLayout),
		})
	}

	errx.OK(c, gin.H{"application_secrets": secretItems})
}

func (s *Server) CreateApplicationSecret(c *gin.Context) {
	userID := currentUserID(c)
	appID := c.Param("application_id")

	var app model.Application
	err := s.DB.Where("id = ?", appID).First(&app).Error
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

	now := time.Now().UTC()
	sec := model.ApplicationSecret{
		AppID:     appID,
		CreatorID: userID,
		Secret:    uuid.NewString(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.DB.Create(&sec).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{
		"application_secret": applicationSecretItem{
			ID:        sec.ID,
			Secret:    sec.Secret,
			CreatedAt: sec.CreatedAt.UTC().Format(naiveDateTimeLayout),
		},
	})
}
