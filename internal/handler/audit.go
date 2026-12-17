package handler

import (
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

type auditEntry struct {
	UserID    int32
	EventType string
	Status    string
	Method    string
	AppID     string
	AppName   string
	Detail    string
}

func clientIPFromContext(c *gin.Context) string {
	if cfIP := strings.TrimSpace(c.GetHeader("CF-Connecting-IP")); cfIP != "" {
		return truncateString(cfIP, 64)
	}
	return truncateString(strings.TrimSpace(c.ClientIP()), 64)
}

func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

func (s *Server) recordAudit(c *gin.Context, e auditEntry) {
	if s.DB == nil || e.UserID <= 0 {
		return
	}
	status := e.Status
	if status == "" {
		status = "success"
	}
	var appIDPtr, appNamePtr, detailPtr *string
	if e.AppID != "" {
		v := truncateString(e.AppID, 255)
		appIDPtr = &v
	}
	if e.AppName != "" {
		v := truncateString(e.AppName, 255)
		appNamePtr = &v
	}
	if e.Detail != "" {
		v := truncateString(e.Detail, 255)
		detailPtr = &v
	}

	rec := model.UserAuditLog{
		UserID:    e.UserID,
		EventType: truncateString(e.EventType, 48),
		Status:    truncateString(status, 16),
		Method:    truncateString(e.Method, 32),
		AppID:     appIDPtr,
		AppName:   appNamePtr,
		IP:        clientIPFromContext(c),
		UserAgent: truncateString(c.Request.UserAgent(), 512),
		Detail:    detailPtr,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.DB.Create(&rec).Error; err != nil {
		slog.Warn("failed to record audit log", "user_id", e.UserID, "event_type", e.EventType, "err", err)
	}
}

type auditLogItem struct {
	ID        int64   `json:"id"`
	EventType string  `json:"event_type"`
	Status    string  `json:"status"`
	Method    string  `json:"method"`
	AppID     *string `json:"app_id"`
	AppName   *string `json:"app_name"`
	IP        string  `json:"ip"`
	UserAgent string  `json:"user_agent"`
	Detail    *string `json:"detail"`
	CreatedAt string  `json:"created_at"`
}

type activityStats struct {
	Logins30d       int64   `json:"logins_30d"`
	Failed30d       int64   `json:"failed_30d"`
	LastLoginAt     *string `json:"last_login_at"`
	LastLoginMethod *string `json:"last_login_method"`
	LastLoginIP     *string `json:"last_login_ip"`
}

var auditCategoryEvents = map[string][]string{
	"login": {"login.success", "login.failed", "logout"},
	"oidc":  {"oidc.authorize"},
	"security": {
		"password.change",
		"mfa.totp_enable",
		"mfa.totp_disable",
		"mfa.recovery_regenerate",
		"mfa.passkey_add",
		"mfa.passkey_delete",
		"grant.revoke",
		"api_key.create",
		"api_key.revoke",
	},
}

func (s *Server) GetUserActivity(c *gin.Context) {
	userID := currentUserID(c)

	category := strings.TrimSpace(c.DefaultQuery("category", "all"))
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 50 {
		pageSize = 50
	}

	q := s.DB.Model(&model.UserAuditLog{}).Where("user_id = ?", userID)
	if events, ok := auditCategoryEvents[category]; ok {
		q = q.Where("event_type IN ?", events)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var logs []model.UserAuditLog
	if err := q.Order("created_at DESC, id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&logs).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	items := make([]auditLogItem, 0, len(logs))
	for _, l := range logs {
		items = append(items, auditLogItem{
			ID:        l.ID,
			EventType: l.EventType,
			Status:    l.Status,
			Method:    l.Method,
			AppID:     l.AppID,
			AppName:   l.AppName,
			IP:        l.IP,
			UserAgent: l.UserAgent,
			Detail:    l.Detail,
			CreatedAt: l.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	since30d := time.Now().UTC().Add(-30 * 24 * time.Hour)
	var stats activityStats
	_ = s.DB.Model(&model.UserAuditLog{}).
		Where("user_id = ? AND event_type = ? AND created_at >= ?", userID, "login.success", since30d).
		Count(&stats.Logins30d).Error
	_ = s.DB.Model(&model.UserAuditLog{}).
		Where("user_id = ? AND event_type = ? AND created_at >= ?", userID, "login.failed", since30d).
		Count(&stats.Failed30d).Error

	var lastLogin model.UserAuditLog
	if err := s.DB.Where("user_id = ? AND event_type = ?", userID, "login.success").
		Order("created_at DESC, id DESC").
		First(&lastLogin).Error; err == nil {
		ts := lastLogin.CreatedAt.UTC().Format(time.RFC3339)
		stats.LastLoginAt = &ts
		if lastLogin.Method != "" {
			m := lastLogin.Method
			stats.LastLoginMethod = &m
		}
		if lastLogin.IP != "" {
			ip := lastLogin.IP
			stats.LastLoginIP = &ip
		}
	}

	errx.OK(c, gin.H{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"stats":     stats,
	})
}
