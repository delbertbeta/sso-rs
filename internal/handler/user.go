package handler

import (
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

type getUserResponse struct {
	ID       int32   `json:"id"`
	Username string  `json:"username"`
	Email    *string `json:"email"`
	FaceURL  *string `json:"face_url"`
	Nickname string  `json:"nickname"`
	SelfInfo *string `json:"self_info"`
}

func (s *Server) GetUser(c *gin.Context) {
	userID := currentUserID(c)

	var user model.User
	err := s.DB.Preload("Face").Where("id = ?", userID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var faceURL *string
	if user.Face != nil {
		u := s.Cfg.CDNBaseURL + user.Face.Path
		faceURL = &u
	}

	errx.OK(c, getUserResponse{
		ID:       user.ID,
		Username: user.Username,
		Email:    user.Email,
		FaceURL:  faceURL,
		Nickname: user.Nickname,
		SelfInfo: user.SelfInfo,
	})
}

type patchUserParams struct {
	Nickname *string `json:"nickname"`
	SelfInfo *string `json:"self_info"`
	FaceID   *string `json:"face_id"`
}

func (p patchUserParams) validate() *errx.AppError {
	if p.Nickname == nil {
		return errx.ValidationError("nickname: required")
	}
	if n := runeLen(*p.Nickname); n < 1 || n > 24 {
		return errx.ValidationError("nickname: length must be between 1 and 24")
	}
	if hasControlChar(*p.Nickname) || hasPaddingSpace(*p.Nickname) {
		return errx.ValidationError("nickname: invalid characters or padding")
	}
	if p.SelfInfo != nil && runeLen(*p.SelfInfo) > 255 {
		return errx.ValidationError("self_info: max length is 255")
	}
	if p.FaceID != nil {
		if hasControlChar(*p.FaceID) || runeLen(*p.FaceID) != 36 {
			return errx.ValidationError("face_id: must be 36 non-control characters")
		}
	}
	return nil
}

func (s *Server) PatchUser(c *gin.Context) {
	userID := currentUserID(c)

	var params patchUserParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	if verr := params.validate(); verr != nil {
		errx.Fail(c, verr)
		return
	}

	if params.FaceID != nil {
		var img model.Image
		err := s.DB.Where("id = ?", *params.FaceID).First(&img).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			errx.Fail(c, errx.ErrImageNotFound)
			return
		}
		if err != nil {
			errx.Fail(c, errx.DatabaseError(err))
			return
		}
		if img.UserID != userID {
			errx.Fail(c, errx.ErrImageNotFound)
			return
		}
	}

	var user model.User
	err := s.DB.Where("id = ?", userID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	selfInfo := ""
	if params.SelfInfo != nil {
		selfInfo = *params.SelfInfo
	}
	updates := map[string]any{
		"nickname":   *params.Nickname,
		"self_info":  selfInfo,
		"updated_at": time.Now().UTC(),
	}
	if params.FaceID != nil {
		updates["face_id"] = *params.FaceID
	}

	if err := s.DB.Model(&user).Updates(updates).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{"msg": "ok"})
}

type patchUserPasswordParams struct {
	OldPassword *string `json:"old_password"`
	NewPassword *string `json:"new_password"`
	RSAToken    *string `json:"rsa_token"`
}

func (p patchUserPasswordParams) validate() *errx.AppError {
	if p.OldPassword == nil || hasControlChar(*p.OldPassword) {
		return errx.ValidationError("old_password: invalid")
	}
	if p.NewPassword == nil || hasControlChar(*p.NewPassword) {
		return errx.ValidationError("new_password: invalid")
	}
	if p.RSAToken == nil || hasControlChar(*p.RSAToken) {
		return errx.ValidationError("rsa_token: invalid")
	}
	return nil
}

func (s *Server) PatchUserPassword(c *gin.Context) {
	userID := currentUserID(c)

	var params patchUserPasswordParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	if verr := params.validate(); verr != nil {
		errx.Fail(c, verr)
		return
	}

	privKey, appErr := s.extractPrivateKey(c, *params.RSAToken)
	if appErr != nil {
		errx.Fail(c, appErr)
		return
	}

	oldPassword, validUTF8, err := crypto.DecryptRSAContent(privKey, *params.OldPassword)
	if err != nil {
		errx.Fail(c, errx.RsaError(err))
		return
	}
	if !validUTF8 {
		errx.Fail(c, errx.ErrDecryptPasswordError)
		return
	}

	newPassword, validUTF8, err := crypto.DecryptRSAContent(privKey, *params.NewPassword)
	if err != nil {
		errx.Fail(c, errx.RsaError(err))
		return
	}
	if !validUTF8 {
		errx.Fail(c, errx.ErrDecryptPasswordError)
		return
	}
	if len(newPassword) != 64 {
		errx.Fail(c, errx.ErrInvalidPasswordLength)
		return
	}

	var user model.User
	err = s.DB.Where("id = ?", userID).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	ok, err := crypto.VerifyPassword(oldPassword, user.Salt, user.PasswordHash)
	if err != nil {
		errx.Fail(c, errx.PasswordError(err))
		return
	}
	if !ok {
		errx.Fail(c, errx.ErrInvalidPassword)
		return
	}

	salt, hash, err := crypto.HashPassword(newPassword, "")
	if err != nil {
		errx.Fail(c, errx.PasswordError(err))
		return
	}

	if err := s.DB.Model(&user).Updates(map[string]any{
		"salt":          salt,
		"password_hash": hash,
		"updated_at":    time.Now().UTC(),
	}).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "password.change",
		Status:    "success",
		Method:    "session",
	})
	errx.OK(c, gin.H{"msg": "ok"})
}
