package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/joho/godotenv"
	"github.com/redis/go-redis/v9"
	"golang.org/x/net/publicsuffix"
)

const RSAPrivateKeyRedisKey = "rsa_private_key"

var SupportImageTypes = map[string]struct{}{
	"gif":  {},
	"bmp":  {},
	"jpg":  {},
	"jpeg": {},
	"png":  {},
	"webp": {},
}

type Config struct {
	DatabaseURL             string
	MySQLDSN                string
	RedisURL                string
	RedisOptions            *redis.Options
	Prod                    bool
	DisableUserRegistration bool
	SessionCookieKey        string
	FrontendOrigin          string // trimmed of trailing '/' for CORS AllowOrigin
	FrontendIssuer          string // with trailing '/' matching Rust url::Url::to_string()
	FrontendSecure          bool
	BackendOrigin           string // optional BACKEND_END_URL (trimmed of trailing '/')
	RootDomain              string
	WebAuthnRPID            string
	WebAuthnRPOrigins       []string
	BucketRegion            string
	BucketName              string
	BucketSecretID          string
	BucketSecretKey         string
	BucketEndpoint          string
	CDNBaseURL              string
	LogLevel                string
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	mustEnv := func(key string) (string, error) {
		v, ok := os.LookupEnv(key)
		if !ok || v == "" {
			return "", fmt.Errorf("%s is not set", key)
		}
		return v, nil
	}

	dbURL, err := mustEnv("DATABASE_URL")
	if err != nil {
		return nil, err
	}
	mysqlDSN, err := ParseMySQLURL(dbURL)
	if err != nil {
		return nil, fmt.Errorf("invalid DATABASE_URL: %w", err)
	}

	redisURL, err := mustEnv("REDIS_URL")
	if err != nil {
		return nil, err
	}
	redisOpts, err := ParseRedisURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("invalid REDIS_URL: %w", err)
	}

	frontendRaw, err := mustEnv("FRONT_END_URL")
	if err != nil {
		return nil, err
	}
	frontendURL, err := url.Parse(frontendRaw)
	if err != nil || frontendURL.Scheme == "" || frontendURL.Host == "" {
		return nil, fmt.Errorf("FRONT_END_URL is invalid")
	}

	rootDomain, err := extractRootDomain(frontendURL.Hostname())
	if err != nil {
		return nil, fmt.Errorf("FRONT_END_URL parse error: %w", err)
	}

	// Match Rust url::Url::to_string(): bare origins get a trailing "/".
	issuer := frontendURL.String()
	if frontendURL.Path == "" {
		issuer += "/"
	}
	origin := strings.TrimRight(issuer, "/")

	bucketRegion, err := mustEnv("BUCKET_REGION")
	if err != nil {
		return nil, err
	}
	bucketName, err := mustEnv("BUCKET_NAME")
	if err != nil {
		return nil, err
	}
	bucketSecretID, err := mustEnv("BUCKET_SECRET_ID")
	if err != nil {
		return nil, err
	}
	bucketSecretKey, err := mustEnv("BUCKET_SECRET_KEY")
	if err != nil {
		return nil, err
	}
	bucketEndpoint, err := mustEnv("BUCKET_ENDPOINT")
	if err != nil {
		return nil, err
	}
	cdnBaseURL, err := mustEnv("CDN_BASE_URL")
	if err != nil {
		return nil, err
	}

	_, prod := os.LookupEnv("PROD")

	backendOrigin := strings.TrimRight(strings.TrimSpace(os.Getenv("BACKEND_END_URL")), "/")
	rpID := envOrDefault("WEBAUTHN_RP_ID", rootDomain)
	rpOrigins := []string{origin}
	if extra := strings.TrimSpace(os.Getenv("WEBAUTHN_RP_ORIGINS")); extra != "" {
		rpOrigins = nil
		for _, item := range strings.Split(extra, ",") {
			if trimmed := strings.TrimRight(strings.TrimSpace(item), "/"); trimmed != "" {
				rpOrigins = append(rpOrigins, trimmed)
			}
		}
		if len(rpOrigins) == 0 {
			rpOrigins = []string{origin}
		}
	}

	return &Config{
		DatabaseURL:             dbURL,
		MySQLDSN:                mysqlDSN,
		RedisURL:                redisURL,
		RedisOptions:            redisOpts,
		Prod:                    prod,
		DisableUserRegistration: envBool("DISABLE_USER_REGISTRATION"),
		SessionCookieKey:        envOrDefault("SESSION_COOKIE_KEY", "delbertbeta-s-sso"),
		FrontendOrigin:          origin,
		FrontendIssuer:          issuer,
		FrontendSecure:          frontendURL.Scheme == "https",
		BackendOrigin:           backendOrigin,
		RootDomain:              rootDomain,
		WebAuthnRPID:            rpID,
		WebAuthnRPOrigins:       rpOrigins,
		BucketRegion:            bucketRegion,
		BucketName:              bucketName,
		BucketSecretID:          bucketSecretID,
		BucketSecretKey:         bucketSecretKey,
		BucketEndpoint:          bucketEndpoint,
		CDNBaseURL:              cdnBaseURL,
		LogLevel:                envOrDefault("RUST_LOG", "info"),
	}, nil
}

func envBool(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true")
}

func envOrDefault(name, fallback string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return fallback
}

func extractRootDomain(host string) (string, error) {
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d, nil
	}
	// Fallback for localhost / IP in local dev tests.
	return host, nil
}

// ParseMySQLURL converts mysql://user:pass@host[:port]/dbname[?params] into a
// go-sql-driver/mysql DSN, safely handling unescaped '@' in passwords.
func ParseMySQLURL(raw string) (string, error) {
	const prefix = "mysql://"
	if !strings.HasPrefix(raw, prefix) {
		return "", fmt.Errorf("must start with mysql://")
	}
	rest := raw[len(prefix):]

	// Strip optional query string.
	var queryParams map[string]string
	if qIdx := strings.Index(rest, "?"); qIdx >= 0 {
		vals, err := url.ParseQuery(rest[qIdx+1:])
		if err != nil {
			return "", err
		}
		queryParams = make(map[string]string, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				queryParams[k] = v[0]
			}
		}
		rest = rest[:qIdx]
	}

	atIdx := strings.LastIndex(rest, "@")
	if atIdx < 0 {
		return "", fmt.Errorf("missing credentials/host separator '@'")
	}
	creds := rest[:atIdx]
	hostAndDB := rest[atIdx+1:]

	user, pass := creds, ""
	if cIdx := strings.Index(creds, ":"); cIdx >= 0 {
		user = creds[:cIdx]
		pass = creds[cIdx+1:]
	}
	if unescaped, err := url.PathUnescape(user); err == nil {
		user = unescaped
	}
	if unescaped, err := url.PathUnescape(pass); err == nil {
		pass = unescaped
	}

	slashIdx := strings.Index(hostAndDB, "/")
	if slashIdx < 0 {
		return "", fmt.Errorf("missing database name")
	}
	addr := hostAndDB[:slashIdx]
	dbName := hostAndDB[slashIdx+1:]
	if !strings.Contains(addr, ":") {
		addr += ":3306"
	}

	cfg := mysqldriver.NewConfig()
	cfg.User = user
	cfg.Passwd = pass
	cfg.Net = "tcp"
	cfg.Addr = addr
	cfg.DBName = dbName
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.Params = map[string]string{"charset": "utf8mb4"}
	for k, v := range queryParams {
		cfg.Params[k] = v
	}

	return cfg.FormatDSN(), nil
}

// ParseRedisURL converts redis://[user:pass@]host[:port][/db] into *redis.Options,
// also handling passwords containing unescaped '@'.
func ParseRedisURL(raw string) (*redis.Options, error) {
	if opts, err := redis.ParseURL(raw); err == nil {
		return opts, nil
	}

	const prefix = "redis://"
	if !strings.HasPrefix(raw, prefix) {
		return nil, fmt.Errorf("unsupported redis url scheme")
	}
	rest := raw[len(prefix):]

	var user, pass string
	hostPart := rest
	if atIdx := strings.LastIndex(rest, "@"); atIdx >= 0 {
		creds := rest[:atIdx]
		hostPart = rest[atIdx+1:]
		if cIdx := strings.Index(creds, ":"); cIdx >= 0 {
			user = creds[:cIdx]
			pass = creds[cIdx+1:]
		} else {
			pass = creds
		}
	}

	addr := hostPart
	db := 0
	if sIdx := strings.Index(hostPart, "/"); sIdx >= 0 {
		addr = hostPart[:sIdx]
		if dbStr := hostPart[sIdx+1:]; dbStr != "" {
			parsedDB, err := strconv.Atoi(dbStr)
			if err != nil {
				return nil, fmt.Errorf("invalid redis db: %w", err)
			}
			db = parsedDB
		}
	}
	if !strings.Contains(addr, ":") {
		addr += ":6379"
	}

	return &redis.Options{
		Addr:     addr,
		Username: user,
		Password: pass,
		DB:       db,
	}, nil
}
