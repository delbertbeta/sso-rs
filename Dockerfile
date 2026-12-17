FROM golang:1.27-alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /sso-rs ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /sso-rs /sso-rs

EXPOSE 3000
EXPOSE 2999

CMD ["/sso-rs"]
