# sso-rs

An implementation of SSO (OpenID Connect Provider) in Go (migrated from Rust with 100% API, gRPC, DB, and Redis Session compatibility).

---

## Quick Deploy

This service depends on:

- MySQL / MariaDB
- Redis
- An S3-compatible object storage service (e.g. Cloudflare R2 / AWS S3)

The HTTP server listens on `3000` and the gRPC server listens on `2999`.

### 1. Prepare `.env`

Create a `.env` file in the project root for local runs, or use the same file with `docker run --env-file`.

```env
DATABASE_URL=mysql://username:password@mysql-host:3306/sso
REDIS_URL=redis://default:password@redis-host:6379/1
FRONT_END_URL=https://sso.example.com
SESSION_COOKIE_KEY=delbertbeta-s-sso

# Optional. Presence enables release mode and runs pending SQL migrations on startup.
PROD=1

# Optional. Defaults to: info
RUST_LOG=info

BUCKET_REGION=auto
BUCKET_NAME=sso-static
BUCKET_SECRET_ID=replace-me
BUCKET_SECRET_KEY=replace-me
BUCKET_ENDPOINT=https://example.r2.cloudflarestorage.com
CDN_BASE_URL=https://static.example.com/
```

### 2. Run with Docker Hub image

```bash
docker pull delbertbeta/sso-rs:main

docker run -d \
  --name sso-rs \
  --restart unless-stopped \
  --env-file .env \
  -p 3000:3000 \
  -p 2999:2999 \
  delbertbeta/sso-rs:main
```

### 3. Build and run locally

```bash
go build -o sso-rs ./cmd/server
./sso-rs
```

### 4. Build Docker image locally

```bash
docker build -t sso-rs:local .

docker run -d \
  --name sso-rs \
  --restart unless-stopped \
  --env-file .env \
  -p 3000:3000 \
  -p 2999:2999 \
  sso-rs:local
```

### Notes

- `FRONT_END_URL` must be a valid public URL. The service derives the cookie root domain from it.
- `SESSION_COOKIE_KEY` defaults to `delbertbeta-s-sso` when omitted.
- `PROD` is treated as a boolean flag by presence. Any value enables production mode and automatic SQL migrations (tracking versions in `seaql_migrations`).
- `BUCKET_*` and `CDN_BASE_URL` are required because image upload paths depend on them.
- Regenerate gRPC protobuf stubs after editing `proto/user.proto`:
  ```bash
  ./scripts/gen-proto.sh
  ```
