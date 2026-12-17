package handler

import (
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

type userGrantItem struct {
	AppID            string   `json:"app_id"`
	AppName          string   `json:"app_name"`
	IconURL          *string  `json:"icon_url"`
	HomepageURL      string   `json:"homepage_url"`
	Description      string   `json:"description"`
	Scopes           []string `json:"scopes"`
	ActiveTokenCount int64    `json:"active_token_count"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
}

func (s *Server) GetUserGrants(c *gin.Context) {
	userID := currentUserID(c)

	var grants []model.ApplicationAccessGrant
	if err := s.DB.Where("user_id = ?", userID).
		Order("updated_at DESC, id DESC").
		Find(&grants).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	if len(grants) == 0 {
		errx.OK(c, gin.H{"grants": []userGrantItem{}})
		return
	}

	appIDs := make([]string, 0, len(grants))
	for _, g := range grants {
		appIDs = append(appIDs, g.AppID)
	}

	var apps []model.Application
	if err := s.DB.Preload("Icon").Where("id IN ?", appIDs).Find(&apps).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	appMap := make(map[string]model.Application, len(apps))
	for _, a := range apps {
		appMap[a.ID] = a
	}

	type tokenCountRow struct {
		ApplicationID string `gorm:"column:application_id"`
		Cnt           int64  `gorm:"column:cnt"`
	}
	var countRows []tokenCountRow
	now := time.Now().UTC()
	_ = s.DB.Model(&model.Token{}).
		Select("application_id, COUNT(*) AS cnt").
		Where("user_id = ? AND application_id IN ? AND (expires_at > ? OR refresh_expires_at > ?)", userID, appIDs, now, now).
		Group("application_id").
		Scan(&countRows).Error
	tokenCounts := make(map[string]int64, len(countRows))
	for _, r := range countRows {
		tokenCounts[r.ApplicationID] = r.Cnt
	}

	items := make([]userGrantItem, 0, len(grants))
	for _, g := range grants {
		app, ok := appMap[g.AppID]
		if !ok {
			continue
		}
		var iconURL *string
		if app.Icon != nil {
			u := s.Cfg.CDNBaseURL + app.Icon.Path
			iconURL = &u
		}
		desc := ""
		if app.Description != nil {
			desc = *app.Description
		}
		items = append(items, userGrantItem{
			AppID:            g.AppID,
			AppName:          app.Name,
			IconURL:          iconURL,
			HomepageURL:      app.HomepageURL,
			Description:      desc,
			Scopes:           normalizeScopeList(g.Scopes),
			ActiveTokenCount: tokenCounts[g.AppID],
			CreatedAt:        g.CreatedAt.UTC().Format(time.RFC3339),
			UpdatedAt:        g.UpdatedAt.UTC().Format(time.RFC3339),
		})
	}

	errx.OK(c, gin.H{"grants": items})
}

func (s *Server) RevokeUserGrant(c *gin.Context) {
	userID := currentUserID(c)
	appID := c.Param("app_id")

	var appName string
	var appErr *errx.AppError

	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		var grant model.ApplicationAccessGrant
		err := tx.Where("user_id = ? AND app_id = ?", userID, appID).First(&grant).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			appErr = errx.ErrNotFound
			return err
		}
		if err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}

		var app model.Application
		if err := tx.Select("id, name").Where("id = ?", appID).First(&app).Error; err == nil {
			appName = app.Name
		}

		if err := tx.Delete(&model.ApplicationAccessGrant{}, "user_id = ? AND app_id = ?", userID, appID).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}
		if err := tx.Delete(&model.Token{}, "user_id = ? AND application_id = ?", userID, appID).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
		}
		if err := tx.Delete(&model.AuthorizationCode{}, "user_id = ? AND application_id = ?", userID, appID).Error; err != nil {
			appErr = errx.DatabaseError(err)
			return err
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

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "grant.revoke",
		Status:    "success",
		Method:    "session",
		AppID:     appID,
		AppName:   appName,
	})
	errx.OK(c, gin.H{})
}
