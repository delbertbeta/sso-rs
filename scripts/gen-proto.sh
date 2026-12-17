#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PKG="github.com/delbertbeta/sso-rs/internal/rpc/pb"

if command -v protoc >/dev/null 2>&1; then
  protoc \
    -I proto \
    --go_out=internal/rpc/pb --go_opt=paths=source_relative --go_opt="Muser.proto=${PKG}" \
    --go-grpc_out=internal/rpc/pb --go-grpc_opt=paths=source_relative --go-grpc_opt="Muser.proto=${PKG}" \
    proto/user.proto
else
  TMP_BIN="$(mktemp -d)"
  trap 'rm -rf "$TMP_BIN"' EXIT
  GOBIN="$TMP_BIN" CGO_ENABLED=0 go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
  GOBIN="$TMP_BIN" CGO_ENABLED=0 go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest

  UID_GID="$(id -u):$(id -g)"
  docker run --rm \
    -v "$ROOT_DIR:/work" \
    -v "$TMP_BIN:/plugins:ro" \
    -w /work \
    alpine:3.21 \
    sh -c "apk add --no-cache protoc >/dev/null && PATH=/plugins:\$PATH protoc \
      -I proto \
      --go_out=internal/rpc/pb --go_opt=paths=source_relative --go_opt='Muser.proto=${PKG}' \
      --go-grpc_out=internal/rpc/pb --go-grpc_opt=paths=source_relative --go-grpc_opt='Muser.proto=${PKG}' \
      proto/user.proto && chown -R ${UID_GID} internal/rpc/pb"
fi
