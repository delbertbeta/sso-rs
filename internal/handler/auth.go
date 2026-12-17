package handler

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

const sessionExpiresSeconds = 60 * 60 * 24 * 15

type registerParams struct {
	Username *string `json:"username"`
	Nickname *string `json:"nickname"`
	Email    *string `json:"email"`
	Password *string `json:"password"`
	RSAToken *string `json:"rsa_token"`
}

func (p registerParams) validate() *errx.AppError {
	if p.Username == nil {
		return errx.ValidationError("username: required")
	}
	if n := runeLen(*p.Username); n < 1 || n > 24 {
		return errx.ValidationError("username: length must be between 1 and 24")
	}
	if hasControlChar(*p.Username) || hasPaddingSpace(*p.Username) {
		return errx.ValidationError("username: invalid characters or padding")
	}

	if p.Nickname == nil {
		return errx.ValidationError("nickname: required")
	}
	if n := runeLen(*p.Nickname); n < 1 || n > 24 {
		return errx.ValidationError("nickname: length must be between 1 and 24")
	}
	if hasControlChar(*p.Nickname) || hasPaddingSpace(*p.Nickname) {
		return errx.ValidationError("nickname: invalid characters or padding")
	}

	if p.Email == nil || !isValidEmail(*p.Email) {
		return errx.ValidationError("email: invalid email")
	}
	if p.Password == nil || hasControlChar(*p.Password) {
		return errx.ValidationError("password: invalid")
	}
	if p.RSAToken == nil || hasControlChar(*p.RSAToken) {
		return errx.ValidationError("rsa_token: invalid")
	}
	return nil
}

func (s *Server) Register(c *gin.Context) {
	if s.Cfg.DisableUserRegistration {
		errx.Fail(c, errx.ErrUserRegistrationDisabled)
		return
	}

	var params registerParams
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

	password, validUTF8, err := crypto.DecryptRSAContent(privKey, *params.Password)
	if err != nil {
		errx.Fail(c, errx.RsaError(err))
		return
	}
	if !validUTF8 {
		errx.Fail(c, errx.ErrDecryptPasswordError)
		return
	}
	if len(password) != 64 {
		errx.Fail(c, errx.ErrInvalidPasswordLength)
		return
	}

	var existing model.User
	err = s.DB.Where("username = ?", *params.Username).First(&existing).Error
	if err == nil {
		errx.Fail(c, errx.ErrDuplicatedUsername)
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	salt, hash, err := crypto.HashPassword(password, "")
	if err != nil {
		errx.Fail(c, errx.PasswordError(err))
		return
	}

	now := time.Now().UTC()
	emptyInfo := ""
	user := model.User{
		Username:     *params.Username,
		Email:        params.Email,
		Nickname:     *params.Nickname,
		Salt:         salt,
		PasswordHash: hash,
		SelfInfo:     &emptyInfo,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.DB.Create(&user).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{"msg": "ok"})
}

type loginParams struct {
	Username *string `json:"username"`
	Password *string `json:"password"`
	RSAToken *string `json:"rsa_token"`
}

func (p loginParams) validate() *errx.AppError {
	if p.Username == nil {
		return errx.ValidationError("username: required")
	}
	if n := runeLen(*p.Username); n < 1 || n > 24 {
		return errx.ValidationError("username: length must be between 1 and 24")
	}
	if hasControlChar(*p.Username) || hasPaddingSpace(*p.Username) {
		return errx.ValidationError("username: invalid characters or padding")
	}
	if p.Password == nil || hasControlChar(*p.Password) {
		return errx.ValidationError("password: invalid")
	}
	if p.RSAToken == nil || hasControlChar(*p.RSAToken) {
		return errx.ValidationError("rsa_token: invalid")
	}
	return nil
}

func (s *Server) Login(c *gin.Context) {
	var params loginParams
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

	password, validUTF8, err := crypto.DecryptRSAContent(privKey, *params.Password)
	if err != nil {
		errx.Fail(c, errx.RsaError(err))
		return
	}
	if !validUTF8 {
		errx.Fail(c, errx.ErrDecryptPasswordError)
		return
	}

	var user model.User
	err = s.DB.Where("username = ?", *params.Username).First(&user).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrLoginFailed)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	ok, err := crypto.VerifyPassword(password, user.Salt, user.PasswordHash)
	if err != nil {
		errx.Fail(c, errx.PasswordError(err))
		return
	}
	if !ok {
		s.recordAudit(c, auditEntry{
			UserID:    user.ID,
			EventType: "login.failed",
			Status:    "failed",
			Method:    "password",
			Detail:    "invalid_password",
		})
		errx.Fail(c, errx.ErrLoginFailed)
		return
	}

	methods, err := s.userMFAMethods(user.ID)
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if len(methods) > 0 {
		mfaToken, err := s.Sessions.Create(
			c.Request.Context(),
			map[string]any{mfaChallengeKey: mfaChallengeData{UserID: user.ID, Methods: methods}},
			mfaChallengeTTL,
		)
		if err != nil {
			errx.Fail(c, errx.UnexpectedError(err))
			return
		}
		errx.OK(c, gin.H{
			"requires_2fa": true,
			"mfa_token":    mfaToken,
			"methods":      methods,
		})
		return
	}

	s.issueLoginSession(c, user.ID, "password")
}

func (s *Server) issueLoginSession(c *gin.Context, userID int32, method string) {
	token, err := s.Sessions.Create(
		c.Request.Context(),
		map[string]any{"user": sessionUser{UserID: userID}},
		time.Duration(sessionExpiresSeconds)*time.Second,
	)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "login.success",
		Status:    "success",
		Method:    method,
	})
	http.SetCookie(c.Writer, s.buildSessionCookie(token, sessionExpiresSeconds))
	errx.OK(c, gin.H{})
}

func (s *Server) Logout(c *gin.Context) {
	ck, err := c.Request.Cookie(s.Cfg.SessionCookieKey)
	if err != nil || ck.Value == "" {
		errx.Fail(c, errx.ErrLoginRequired)
		return
	}
	sess, err := s.Sessions.Load(c.Request.Context(), ck.Value)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	if sess == nil {
		errx.Fail(c, errx.ErrLoginRequired)
		return
	}

	var u sessionUser
	hasUser, _ := sess.Get("user", &u)

	if err := s.Sessions.Destroy(c.Request.Context(), ck.Value); err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	if hasUser && u.UserID > 0 {
		s.recordAudit(c, auditEntry{
			UserID:    u.UserID,
			EventType: "logout",
			Status:    "success",
			Method:    "session",
		})
	}

	// MaxAge: -1 makes Go's http.SetCookie emit `Max-Age=0`, matching Rust's logout cookie.
	http.SetCookie(c.Writer, s.buildSessionCookie("logout", -1))
	errx.OK(c, gin.H{})
}

func (s *Server) buildSessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     s.Cfg.SessionCookieKey,
		Value:    value,
		Path:     "/",
		Domain:   s.Cfg.RootDomain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.Cfg.FrontendSecure,
		SameSite: http.SameSiteLaxMode,
	}
}

func (s *Server) extractPrivateKey(c *gin.Context, rsaToken string) (string, *errx.AppError) {
	sess, err := s.Sessions.Load(c.Request.Context(), rsaToken)
	if err != nil {
		return "", errx.UnexpectedError(err)
	}
	if sess == nil {
		return "", errx.ErrInvalidRsaToken
	}
	var privKey string
	ok, err := sess.Get(config.RSAPrivateKeyRedisKey, &privKey)
	if err != nil || !ok {
		return "", errx.ErrInvalidRsaToken
	}
	return privKey, nil
}
