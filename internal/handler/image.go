package handler

import (
	"errors"
	"fmt"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

type postImageParams struct {
	ImageType string `json:"image_type"`
}

func (s *Server) PostImage(c *gin.Context) {
	userID := currentUserID(c)

	var params postImageParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	if _, ok := config.SupportImageTypes[params.ImageType]; !ok {
		errx.Fail(c, errx.ValidationError("image_type: ImageType not support"))
		return
	}

	id := uuid.NewString()
	path := fmt.Sprintf("images/%s.%s", id, params.ImageType)

	presignedURL, err := s.S3.PresignPutObject(c.Request.Context(), path, 10*time.Minute)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	now := time.Now().UTC()
	uploaded := int8(0)
	img := model.Image{
		ID:        id,
		Path:      path,
		Uploaded:  &uploaded,
		UserID:    userID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.DB.Create(&img).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{
		"image_path": path,
		"image_id":   id,
		"token": gin.H{
			"presigned_url": presignedURL,
			"start_time":    now.Unix(),
			"expired_time":  now.Add(600 * time.Second).Unix(),
		},
	})
}

func (s *Server) PatchImage(c *gin.Context) {
	userID := currentUserID(c)
	imageID := c.Param("image_id")

	var img model.Image
	err := s.DB.Where("id = ?", imageID).First(&img).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	if img.UserID != userID {
		errx.Fail(c, errx.ErrPermissionDenied)
		return
	}
	if img.Uploaded != nil && *img.Uploaded != 0 {
		errx.OK(c, gin.H{})
		return
	}

	exists, err := s.S3.ObjectExists(c.Request.Context(), img.Path)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	if !exists {
		errx.Fail(c, errx.ErrNotFound)
		return
	}

	if err := s.DB.Model(&img).Updates(map[string]any{
		"uploaded":   int8(1),
		"updated_at": time.Now().UTC(),
	}).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{})
}
