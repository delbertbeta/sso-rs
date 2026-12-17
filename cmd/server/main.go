package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/crypto"
	"github.com/delbertbeta/sso-rs/internal/handler"
	"github.com/delbertbeta/sso-rs/internal/rpc"
	"github.com/delbertbeta/sso-rs/internal/rpc/pb"
	"github.com/delbertbeta/sso-rs/internal/session"
	"github.com/delbertbeta/sso-rs/internal/storage"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("load config failed", "err", err)
		os.Exit(1)
	}

	initLogger(cfg.LogLevel)
	if cfg.Prod {
		gin.SetMode(gin.ReleaseMode)
	}

	db, err := storage.NewMySQL(cfg.MySQLDSN)
	if err != nil {
		slog.Error("connect mysql failed", "err", err)
		os.Exit(1)
	}
	if cfg.Prod {
		if err := storage.RunMigrations(db); err != nil {
			slog.Error("run migrations failed", "err", err)
			os.Exit(1)
		}
	}

	rdb := redis.NewClient(cfg.RedisOptions)
	sessions := session.NewStore(rdb)

	s3Store, err := storage.NewS3Store(context.Background(), cfg)
	if err != nil {
		slog.Error("init s3 client failed", "err", err)
		os.Exit(1)
	}

	oidcKeys, err := crypto.LoadOrCreateOIDCKeys(db)
	if err != nil {
		slog.Error("init oidc keys failed", "err", err)
		os.Exit(1)
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RootDomain + " SSO",
		RPID:          cfg.WebAuthnRPID,
		RPOrigins:     cfg.WebAuthnRPOrigins,
	})
	if err != nil {
		slog.Error("init webauthn failed", "err", err)
		os.Exit(1)
	}

	router := handler.NewRouter(&handler.Server{
		Cfg:      cfg,
		DB:       db,
		Sessions: sessions,
		S3:       s3Store,
		OIDCKeys: oidcKeys,
		WebAuthn: wa,
	})

	httpSrv := &http.Server{
		Addr:              ":3000",
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	grpcLis, err := net.Listen("tcp", ":2999")
	if err != nil {
		slog.Error("listen grpc failed", "err", err)
		os.Exit(1)
	}
	grpcSrv := grpc.NewServer()
	pb.RegisterUserServiceServer(grpcSrv, rpc.NewUserService(cfg, db, sessions))

	errCh := make(chan error, 2)
	go func() {
		slog.Info("listening HTTP", "addr", httpSrv.Addr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		slog.Info("listening gRPC", "addr", grpcLis.Addr().String())
		if err := grpcSrv.Serve(grpcLis); err != nil {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		slog.Info("shutting down", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		grpcSrv.GracefulStop()
		_ = httpSrv.Shutdown(ctx)
		_ = rdb.Close()
	case err := <-errCh:
		slog.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func initLogger(levelStr string) {
	level := slog.LevelInfo
	lower := strings.ToLower(levelStr)
	switch {
	case strings.Contains(lower, "debug") || strings.Contains(lower, "trace"):
		level = slog.LevelDebug
	case strings.Contains(lower, "warn"):
		level = slog.LevelWarn
	case strings.Contains(lower, "error"):
		level = slog.LevelError
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})))
}
