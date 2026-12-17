package handler

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
)

const (
	mfaChallengeTTL        = 5 * time.Minute
	mfaMaxAttempts         = 5
	mfaChallengeKey        = "mfa_challenge"
	webauthnSessionKey     = "webauthn_session"
	webauthnUserIDKey      = "webauthn_user_id"
	webauthnMFATokenKey    = "webauthn_mfa_token"
	totpPendingSecretKey   = "totp_pending_secret"
	passkeyMaxNameRunes    = 64
	defaultPasskeyName     = "Passkey"
)

type mfaChallengeData struct {
	UserID   int32    `json:"user_id"`
	Methods  []string `json:"methods"`
	Attempts int      `json:"attempts"`
}

// webAuthnUser adapts model.User + []model.UserPasskey to webauthn.User.
type webAuthnUser struct {
	user     model.User
	passkeys []model.UserPasskey
}

func (u *webAuthnUser) WebAuthnID() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(u.user.ID))
	return buf
}

func (u *webAuthnUser) WebAuthnName() string {
	return u.user.Username
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	if u.user.Nickname != "" {
		return u.user.Nickname
	}
	return u.user.Username
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, 0, len(u.passkeys))
	for _, pk := range u.passkeys {
		rawID, err := base64.RawURLEncoding.DecodeString(pk.CredentialID)
		if err != nil {
			continue
		}
		aaguid, _ := hex.DecodeString(pk.AAGUID)
		var transports []protocol.AuthenticatorTransport
		if pk.Transports != "" {
			for _, t := range strings.Split(pk.Transports, ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					transports = append(transports, protocol.AuthenticatorTransport(trimmed))
				}
			}
		}
		creds = append(creds, webauthn.Credential{
			ID:        rawID,
			PublicKey: pk.PublicKey,
			Transport: transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: pk.BackupEligible,
				BackupState:    pk.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    aaguid,
				SignCount: pk.SignCount,
			},
		})
	}
	return creds
}

func (s *Server) loadWebAuthnUser(userID int32) (*webAuthnUser, error) {
	var user model.User
	if err := s.DB.Where("id = ?", userID).First(&user).Error; err != nil {
		return nil, err
	}
	var passkeys []model.UserPasskey
	if err := s.DB.Where("user_id = ?", userID).Order("created_at desc").Find(&passkeys).Error; err != nil {
		return nil, err
	}
	return &webAuthnUser{user: user, passkeys: passkeys}, nil
}

func (s *Server) userMFAMethods(userID int32) ([]string, error) {
	var methods []string
	var totpRec model.UserTOTP
	err := s.DB.Where("user_id = ? AND enabled = ?", userID, true).First(&totpRec).Error
	if err == nil {
		methods = append(methods, "totp")
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}

	var passkeyCount int64
	if err := s.DB.Model(&model.UserPasskey{}).Where("user_id = ?", userID).Count(&passkeyCount).Error; err != nil {
		return nil, err
	}
	if passkeyCount > 0 {
		methods = append(methods, "passkey")
	}
	return methods, nil
}

// --- User MFA Management (authenticated) ---

type passkeyItem struct {
	ID         int32   `json:"id"`
	Name       string  `json:"name"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt *string `json:"last_used_at"`
}

func (s *Server) GetUserMFA(c *gin.Context) {
	userID := currentUserID(c)

	var totpRec model.UserTOTP
	totpEnabled := false
	err := s.DB.Where("user_id = ? AND enabled = ?", userID, true).First(&totpRec).Error
	if err == nil {
		totpEnabled = true
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var remainingRecovery int64
	if totpEnabled {
		if err := s.DB.Model(&model.UserRecoveryCode{}).
			Where("user_id = ? AND used_at IS NULL", userID).
			Count(&remainingRecovery).Error; err != nil {
			errx.Fail(c, errx.DatabaseError(err))
			return
		}
	}

	var passkeys []model.UserPasskey
	if err := s.DB.Where("user_id = ?", userID).Order("created_at desc").Find(&passkeys).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	items := make([]passkeyItem, 0, len(passkeys))
	for _, pk := range passkeys {
		var lastUsed *string
		if pk.LastUsedAt != nil {
			formatted := pk.LastUsedAt.UTC().Format(naiveDateTimeLayout)
			lastUsed = &formatted
		}
		items = append(items, passkeyItem{
			ID:         pk.ID,
			Name:       pk.Name,
			CreatedAt:  pk.CreatedAt.UTC().Format(naiveDateTimeLayout),
			LastUsedAt: lastUsed,
		})
	}

	errx.OK(c, gin.H{
		"totp_enabled":             totpEnabled,
		"recovery_codes_remaining": remainingRecovery,
		"passkeys":                 items,
	})
}

func (s *Server) SetupTOTP(c *gin.Context) {
	userID := currentUserID(c)

	var existing model.UserTOTP
	if err := s.DB.Where("user_id = ? AND enabled = ?", userID, true).First(&existing).Error; err == nil {
		errx.Fail(c, errx.ErrMFAAlreadyEnabled)
		return
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	var user model.User
	if err := s.DB.Where("id = ?", userID).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			errx.Fail(c, errx.ErrNotFound)
			return
		}
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	secret, otpauthURL, err := crypto.GenerateTOTP(s.Cfg.RootDomain, user.Username)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	now := time.Now().UTC()
	rec := model.UserTOTP{
		UserID:    userID,
		Secret:    secret,
		Enabled:   false,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.DB.Save(&rec).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	errx.OK(c, gin.H{
		"secret":      secret,
		"otpauth_url": otpauthURL,
	})
}

type totpCodeParams struct {
	Code string `json:"code"`
}

func (s *Server) ConfirmTOTP(c *gin.Context) {
	userID := currentUserID(c)

	var params totpCodeParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}

	var rec model.UserTOTP
	err := s.DB.Where("user_id = ?", userID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrMFANotEnabled)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if rec.Enabled {
		errx.Fail(c, errx.ErrMFAAlreadyEnabled)
		return
	}
	if !crypto.ValidateTOTP(params.Code, rec.Secret) {
		errx.Fail(c, errx.ErrInvalidMFACode)
		return
	}

	plainCodes, err := crypto.GenerateRecoveryCodes(crypto.RecoveryCodeCount)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	now := time.Now().UTC()
	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&model.UserTOTP{}).
			Where("user_id = ?", userID).
			Updates(map[string]any{"enabled": true, "updated_at": now}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&model.UserRecoveryCode{}).Error; err != nil {
			return err
		}
		rows := make([]model.UserRecoveryCode, 0, len(plainCodes))
		for _, code := range plainCodes {
			rows = append(rows, model.UserRecoveryCode{
				UserID:    userID,
				CodeHash:  crypto.HashRecoveryCode(code),
				CreatedAt: now,
			})
		}
		return tx.Create(&rows).Error
	})
	if txErr != nil {
		errx.Fail(c, errx.DatabaseError(txErr))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "mfa.totp_enable",
		Status:    "success",
		Method:    "session",
	})
	errx.OK(c, gin.H{"recovery_codes": plainCodes})
}

func (s *Server) RegenerateRecoveryCodes(c *gin.Context) {
	userID := currentUserID(c)

	var params totpCodeParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}

	var rec model.UserTOTP
	err := s.DB.Where("user_id = ? AND enabled = ?", userID, true).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrMFANotEnabled)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if !crypto.ValidateTOTP(params.Code, rec.Secret) {
		errx.Fail(c, errx.ErrInvalidMFACode)
		return
	}

	plainCodes, err := crypto.GenerateRecoveryCodes(crypto.RecoveryCodeCount)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	now := time.Now().UTC()
	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&model.UserRecoveryCode{}).Error; err != nil {
			return err
		}
		rows := make([]model.UserRecoveryCode, 0, len(plainCodes))
		for _, code := range plainCodes {
			rows = append(rows, model.UserRecoveryCode{
				UserID:    userID,
				CodeHash:  crypto.HashRecoveryCode(code),
				CreatedAt: now,
			})
		}
		return tx.Create(&rows).Error
	})
	if txErr != nil {
		errx.Fail(c, errx.DatabaseError(txErr))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "mfa.recovery_regenerate",
		Status:    "success",
		Method:    "session",
	})
	errx.OK(c, gin.H{"recovery_codes": plainCodes})
}

func (s *Server) DisableTOTP(c *gin.Context) {
	userID := currentUserID(c)

	var params totpCodeParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}

	var rec model.UserTOTP
	err := s.DB.Where("user_id = ? AND enabled = ?", userID, true).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrMFANotEnabled)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	valid := crypto.ValidateTOTP(params.Code, rec.Secret)
	if !valid {
		var rc model.UserRecoveryCode
		hash := crypto.HashRecoveryCode(params.Code)
		if err := s.DB.Where("user_id = ? AND code_hash = ? AND used_at IS NULL", userID, hash).First(&rc).Error; err == nil {
			valid = true
		}
	}
	if !valid {
		errx.Fail(c, errx.ErrInvalidMFACode)
		return
	}

	txErr := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&model.UserRecoveryCode{}).Error; err != nil {
			return err
		}
		return tx.Where("user_id = ?", userID).Delete(&model.UserTOTP{}).Error
	})
	if txErr != nil {
		errx.Fail(c, errx.DatabaseError(txErr))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "mfa.totp_disable",
		Status:    "success",
		Method:    "session",
	})
	errx.OK(c, gin.H{"msg": "ok"})
}

// --- Passkey Registration & Management (authenticated) ---

func (s *Server) BeginPasskeyRegister(c *gin.Context) {
	if s.WebAuthn == nil {
		errx.Fail(c, errx.UnexpectedError(errors.New("webauthn not configured")))
		return
	}
	userID := currentUserID(c)
	waUser, err := s.loadWebAuthnUser(userID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			errx.Fail(c, errx.ErrNotFound)
			return
		}
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(waUser.WebAuthnCredentials()))
	for _, cred := range waUser.WebAuthnCredentials() {
		exclusions = append(exclusions, cred.Descriptor())
	}

	creation, sessData, err := s.WebAuthn.BeginRegistration(
		waUser,
		webauthn.WithExclusions(exclusions),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	challengeToken, err := s.Sessions.Create(c.Request.Context(), map[string]any{
		webauthnSessionKey: sessData,
		webauthnUserIDKey:  userID,
	}, mfaChallengeTTL)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	errx.OK(c, gin.H{
		"challenge_token": challengeToken,
		"options":         creation,
	})
}

type finishPasskeyRegisterParams struct {
	ChallengeToken string          `json:"challenge_token"`
	Name           string          `json:"name"`
	Credential     json.RawMessage `json:"credential"`
}

func (s *Server) FinishPasskeyRegister(c *gin.Context) {
	if s.WebAuthn == nil {
		errx.Fail(c, errx.UnexpectedError(errors.New("webauthn not configured")))
		return
	}
	userID := currentUserID(c)

	var params finishPasskeyRegisterParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	if params.ChallengeToken == "" || len(params.Credential) == 0 {
		errx.Fail(c, errx.ValidationError("challenge_token and credential are required"))
		return
	}
	name := strings.TrimSpace(params.Name)
	if name == "" {
		name = defaultPasskeyName
	}
	if runeLen(name) > passkeyMaxNameRunes || hasControlChar(name) {
		errx.Fail(c, errx.ValidationError("name: max 64 non-control characters"))
		return
	}

	sess, err := s.Sessions.Load(c.Request.Context(), params.ChallengeToken)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	if sess == nil {
		errx.Fail(c, errx.ErrInvalidMFAToken)
		return
	}
	var storedUserID int32
	var sessData webauthn.SessionData
	ok1, err1 := sess.Get(webauthnUserIDKey, &storedUserID)
	ok2, err2 := sess.Get(webauthnSessionKey, &sessData)
	if err1 != nil || err2 != nil || !ok1 || !ok2 || storedUserID != userID {
		errx.Fail(c, errx.ErrInvalidMFAToken)
		return
	}

	waUser, err := s.loadWebAuthnUser(userID)
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(params.Credential)
	if err != nil {
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	cred, err := s.WebAuthn.CreateCredential(waUser, sessData, parsed)
	if err != nil {
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	_ = s.Sessions.Destroy(c.Request.Context(), params.ChallengeToken)

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	now := time.Now().UTC()
	rec := model.UserPasskey{
		UserID:         userID,
		Name:           name,
		CredentialID:   base64.RawURLEncoding.EncodeToString(cred.ID),
		PublicKey:      cred.PublicKey,
		AAGUID:         hex.EncodeToString(cred.Authenticator.AAGUID),
		SignCount:      cred.Authenticator.SignCount,
		Transports:     strings.Join(transports, ","),
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		CreatedAt:      now,
	}
	if err := s.DB.Create(&rec).Error; err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "mfa.passkey_add",
		Status:    "success",
		Method:    "session",
		Detail:    rec.Name,
	})
	errx.OK(c, gin.H{
		"passkey": passkeyItem{
			ID:        rec.ID,
			Name:      rec.Name,
			CreatedAt: rec.CreatedAt.UTC().Format(naiveDateTimeLayout),
		},
	})
}

func (s *Server) DeletePasskey(c *gin.Context) {
	userID := currentUserID(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		errx.Fail(c, errx.ErrNotFound)
		return
	}

	res := s.DB.Where("id = ? AND user_id = ?", id, userID).Delete(&model.UserPasskey{})
	if res.Error != nil {
		errx.Fail(c, errx.DatabaseError(res.Error))
		return
	}
	if res.RowsAffected == 0 {
		errx.Fail(c, errx.ErrNotFound)
		return
	}
	s.recordAudit(c, auditEntry{
		UserID:    userID,
		EventType: "mfa.passkey_delete",
		Status:    "success",
		Method:    "session",
	})
	errx.OK(c, gin.H{"msg": "ok"})
}

// --- 2FA Login Step 2 (TOTP / Recovery Code & Passkey) ---

type verifyMFATOTPParams struct {
	MFAToken string `json:"mfa_token"`
	Code     string `json:"code"`
}

func (s *Server) LoginVerifyTOTP(c *gin.Context) {
	var params verifyMFATOTPParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	if params.MFAToken == "" || strings.TrimSpace(params.Code) == "" {
		errx.Fail(c, errx.ErrInvalidMFACode)
		return
	}

	challenge, appErr := s.loadMFAChallenge(c, params.MFAToken)
	if appErr != nil {
		errx.Fail(c, appErr)
		return
	}

	var rec model.UserTOTP
	err := s.DB.Where("user_id = ? AND enabled = ?", challenge.UserID, true).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		errx.Fail(c, errx.ErrMFANotEnabled)
		return
	}
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	loginMethod := "password+totp"
	verified := crypto.ValidateTOTP(params.Code, rec.Secret)
	if !verified {
		hash := crypto.HashRecoveryCode(params.Code)
		now := time.Now().UTC()
		res := s.DB.Model(&model.UserRecoveryCode{}).
			Where("user_id = ? AND code_hash = ? AND used_at IS NULL", challenge.UserID, hash).
			Update("used_at", now)
		if res.Error != nil {
			errx.Fail(c, errx.DatabaseError(res.Error))
			return
		}
		if res.RowsAffected > 0 {
			verified = true
			loginMethod = "password+recovery_code"
		}
	}

	if !verified {
		s.recordAudit(c, auditEntry{
			UserID:    challenge.UserID,
			EventType: "login.failed",
			Status:    "failed",
			Method:    "password+totp",
			Detail:    "invalid_2fa_code",
		})
		challenge.Attempts++
		if challenge.Attempts >= mfaMaxAttempts {
			_ = s.Sessions.Destroy(c.Request.Context(), params.MFAToken)
		} else {
			_ = s.Sessions.Update(c.Request.Context(), params.MFAToken, map[string]any{
				mfaChallengeKey: challenge,
			}, mfaChallengeTTL)
		}
		errx.Fail(c, errx.ErrInvalidMFACode)
		return
	}

	_ = s.Sessions.Destroy(c.Request.Context(), params.MFAToken)
	s.issueLoginSession(c, challenge.UserID, loginMethod)
}

type mfaPasskeyBeginParams struct {
	MFAToken string `json:"mfa_token"`
}

func (s *Server) Login2FAPasskeyBegin(c *gin.Context) {
	if s.WebAuthn == nil {
		errx.Fail(c, errx.UnexpectedError(errors.New("webauthn not configured")))
		return
	}
	var params mfaPasskeyBeginParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	challenge, appErr := s.loadMFAChallenge(c, params.MFAToken)
	if appErr != nil {
		errx.Fail(c, appErr)
		return
	}

	waUser, err := s.loadWebAuthnUser(challenge.UserID)
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}
	if len(waUser.WebAuthnCredentials()) == 0 {
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	assertion, sessData, err := s.WebAuthn.BeginLogin(waUser)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	challengeToken, err := s.Sessions.Create(c.Request.Context(), map[string]any{
		webauthnSessionKey:  sessData,
		webauthnUserIDKey:   challenge.UserID,
		webauthnMFATokenKey: params.MFAToken,
	}, mfaChallengeTTL)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	errx.OK(c, gin.H{
		"challenge_token": challengeToken,
		"options":         assertion,
	})
}

type finishPasskeyLoginParams struct {
	ChallengeToken string          `json:"challenge_token"`
	Credential     json.RawMessage `json:"credential"`
}

func (s *Server) Login2FAPasskeyFinish(c *gin.Context) {
	if s.WebAuthn == nil {
		errx.Fail(c, errx.UnexpectedError(errors.New("webauthn not configured")))
		return
	}
	var params finishPasskeyLoginParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	sess, err := s.Sessions.Load(c.Request.Context(), params.ChallengeToken)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	if sess == nil {
		errx.Fail(c, errx.ErrInvalidMFAToken)
		return
	}
	var userID int32
	var mfaToken string
	var sessData webauthn.SessionData
	ok1, err1 := sess.Get(webauthnUserIDKey, &userID)
	ok2, err2 := sess.Get(webauthnSessionKey, &sessData)
	_, _ = sess.Get(webauthnMFATokenKey, &mfaToken)
	if err1 != nil || err2 != nil || !ok1 || !ok2 {
		errx.Fail(c, errx.ErrInvalidMFAToken)
		return
	}

	waUser, err := s.loadWebAuthnUser(userID)
	if err != nil {
		errx.Fail(c, errx.DatabaseError(err))
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(params.Credential)
	if err != nil {
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	cred, err := s.WebAuthn.ValidateLogin(waUser, sessData, parsed)
	if err != nil {
		s.recordAudit(c, auditEntry{
			UserID:    userID,
			EventType: "login.failed",
			Status:    "failed",
			Method:    "password+passkey",
			Detail:    "passkey_verification_failed",
		})
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	s.updatePasskeyUsage(cred)
	_ = s.Sessions.Destroy(c.Request.Context(), params.ChallengeToken)
	if mfaToken != "" {
		_ = s.Sessions.Destroy(c.Request.Context(), mfaToken)
	}
	s.issueLoginSession(c, userID, "password+passkey")
}

// --- Passwordless Discoverable Passkey Login ---

func (s *Server) PasskeyLoginBegin(c *gin.Context) {
	if s.WebAuthn == nil {
		errx.Fail(c, errx.UnexpectedError(errors.New("webauthn not configured")))
		return
	}
	assertion, sessData, err := s.WebAuthn.BeginDiscoverableLogin()
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	challengeToken, err := s.Sessions.Create(c.Request.Context(), map[string]any{
		webauthnSessionKey: sessData,
	}, mfaChallengeTTL)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	errx.OK(c, gin.H{
		"challenge_token": challengeToken,
		"options":         assertion,
	})
}

func (s *Server) PasskeyLoginFinish(c *gin.Context) {
	if s.WebAuthn == nil {
		errx.Fail(c, errx.UnexpectedError(errors.New("webauthn not configured")))
		return
	}
	var params finishPasskeyLoginParams
	if err := c.ShouldBindJSON(&params); err != nil {
		errx.Fail(c, errx.JSONError(err))
		return
	}
	sess, err := s.Sessions.Load(c.Request.Context(), params.ChallengeToken)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}
	if sess == nil {
		errx.Fail(c, errx.ErrInvalidMFAToken)
		return
	}
	var sessData webauthn.SessionData
	ok, err := sess.Get(webauthnSessionKey, &sessData)
	if err != nil || !ok {
		errx.Fail(c, errx.ErrInvalidMFAToken)
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(params.Credential)
	if err != nil {
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	var matchedUserID int32
	_, cred, err := s.WebAuthn.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		credIDStr := base64.RawURLEncoding.EncodeToString(rawID)
		var pk model.UserPasskey
		if err := s.DB.Where("credential_id = ?", credIDStr).First(&pk).Error; err != nil {
			return nil, err
		}
		matchedUserID = pk.UserID
		return s.loadWebAuthnUser(pk.UserID)
	}, sessData, parsed)
	if err != nil {
		if matchedUserID > 0 {
			s.recordAudit(c, auditEntry{
				UserID:    matchedUserID,
				EventType: "login.failed",
				Status:    "failed",
				Method:    "passkey",
				Detail:    "passkey_verification_failed",
			})
		}
		errx.Fail(c, errx.ErrPasskeyFailed)
		return
	}

	s.updatePasskeyUsage(cred)
	_ = s.Sessions.Destroy(c.Request.Context(), params.ChallengeToken)
	s.issueLoginSession(c, matchedUserID, "passkey")
}

func (s *Server) updatePasskeyUsage(cred *webauthn.Credential) {
	if cred == nil {
		return
	}
	now := time.Now().UTC()
	credIDStr := base64.RawURLEncoding.EncodeToString(cred.ID)
	_ = s.DB.Model(&model.UserPasskey{}).
		Where("credential_id = ?", credIDStr).
		Updates(map[string]any{
			"sign_count":   cred.Authenticator.SignCount,
			"backup_state": cred.Flags.BackupState,
			"last_used_at": now,
		}).Error
}

func (s *Server) loadMFAChallenge(c *gin.Context, mfaToken string) (*mfaChallengeData, *errx.AppError) {
	if mfaToken == "" {
		return nil, errx.ErrInvalidMFAToken
	}
	sess, err := s.Sessions.Load(c.Request.Context(), mfaToken)
	if err != nil {
		return nil, errx.UnexpectedError(err)
	}
	if sess == nil {
		return nil, errx.ErrInvalidMFAToken
	}
	var data mfaChallengeData
	ok, err := sess.Get(mfaChallengeKey, &data)
	if err != nil || !ok {
		return nil, errx.ErrInvalidMFAToken
	}
	return &data, nil
}
