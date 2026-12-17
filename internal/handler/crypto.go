package handler

import (
	"time"

	"github.com/gin-gonic/gin"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/errx"
)

const rsaExpiresSeconds = 10 * 60

func (s *Server) GetRSAKey(c *gin.Context) {
	privPEM, pubPEM, err := crypto.GenerateLoginRSAKeyPair()
	if err != nil {
		errx.Fail(c, errx.RsaError(err))
		return
	}

	token, err := s.Sessions.Create(
		c.Request.Context(),
		map[string]any{config.RSAPrivateKeyRedisKey: privPEM},
		time.Duration(rsaExpiresSeconds)*time.Second,
	)
	if err != nil {
		errx.Fail(c, errx.UnexpectedError(err))
		return
	}

	errx.OK(c, gin.H{
		"public_key": pubPEM,
		"expires":    rsaExpiresSeconds,
		"token":      token,
	})
}
