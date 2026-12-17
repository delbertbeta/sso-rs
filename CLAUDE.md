# CLAUDE.md

This file provides guidance to coding agents working in this repository.

## Common Commands

- **Build the project**:
  ```bash
  go build -o sso-rs ./cmd/server
  ```
- **Run the application**:
  ```bash
  go run ./cmd/server            # Runs HTTP (port 3000) and gRPC (port 2999)
  ```
- **Run tests**:
  ```bash
  go test ./...                  # Unit + golden-vector tests
  SSO_E2E=1 go test -v ./internal/handler -run TestFullE2EAgainstStaging
  ```
- **Regenerate gRPC protobufs** (from `proto/user.proto`):
  ```bash
  ./scripts/gen-proto.sh
  ```
- **Docker build**:
  ```bash
  docker build -t sso-rs .
  ```

## Required Environment Variables

Create a `.env` file in the root directory:
```env
DATABASE_URL=mysql://user:password@host:3306/database_name
REDIS_URL=redis://default:password@host:6379/1
FRONT_END_URL=https://sso.example.com
BUCKET_REGION=auto
BUCKET_NAME=sso-static
BUCKET_SECRET_ID=...
BUCKET_SECRET_KEY=...
BUCKET_ENDPOINT=https://example.r2.cloudflarestorage.com
CDN_BASE_URL=https://static.example.com/
```

Optional environment variables:
- `PROD`: Presence enables release mode and automatic SQL migrations on startup.
- `SESSION_COOKIE_KEY`: Defaults to `delbertbeta-s-sso`.
- `DISABLE_USER_REGISTRATION`: Set `1` or `true` to disable registration.
- `RUST_LOG`: Optional log level (`debug`, `info`, `warn`, `error`).

## Architecture Overview

SSO (OpenID Connect 1.0) service written in Go (migrated 1:1 from Rust `sso-rs`), serving HTTP on `:3000` and gRPC (`sso.rs.UserService`) on `:2999`.

### Package Layout
```text
cmd/server/main.go             # Entry point (HTTP + gRPC + graceful shutdown)
proto/user.proto               # Protobuf IDL (sso.rs.UserService)
scripts/gen-proto.sh           # Docker-backed protoc generation script
internal/
├── config/                    # Env & DSN parsing (supports '@' in passwords, eTLD+1 root domain)
├── crypto/                    # PBKDF2-HMAC-SHA256 (600k iters), 1024-bit login RSA, OIDC RS256/JWK
├── errx/                      # Business error codes (100-112, 403, 500-504) & response helpers
├── handler/                   # Gin router, CORS, session auth middleware, all REST + OIDC handlers
├── model/                     # GORM entities (singular table names matching SeaORM schema)
├── rpc/                       # gRPC UserService implementation + generated pb/
├── session/                   # Redis session store (100% compatible with Rust async-session 3.0 BLAKE3 format)
└── storage/                   # MySQL/GORM, S3/R2 client, embedded SQL migrations (seaql_migrations)
```

### Compatibility Guarantees
- **Passwords**: PBKDF2-HMAC-SHA256 (600,000 iterations, 32-byte key, unpadded Base64 salt & hash), byte-for-byte compatible with legacy Rust `pbkdf2 0.12`.
- **Sessions**: Cookie -> `base64(blake3(base64_decode(cookie)))` Redis key + `async-session 3.0` JSON format.
- **Migrations**: Embedded SQL migrations in `internal/storage/migrations/` reuse `seaql_migrations` table and skip previously applied SeaORM versions.
