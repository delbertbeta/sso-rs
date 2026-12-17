package session

import (
	"encoding/json"
	"testing"
)

func TestSessionMatchesRustAsyncSessionGoldenVector(t *testing.T) {
	// Golden vector generated directly by Rust async-session 3.0.0.
	const (
		rustCookie    = "XrVUPnFbszXB5ZX6L33jYgzuegHYVEtofS4Y3K2ehBxDh5MYvgHrppClAiwv07QXsWiX6iuRpOHq4r8P9hFHeQ=="
		wantRedisKey  = "f4z2NEIPwdOksh9RGaQQz9/12WBChngSjf1QFTPD8bo="
		rustJSON      = `{"id":"f4z2NEIPwdOksh9RGaQQz9/12WBChngSjf1QFTPD8bo=","expiry":"2099-12-17T05:52:08.952298735Z","data":{"user":"{\"user_id\":42}"}}`
	)

	gotID, err := IDFromCookieValue(rustCookie)
	if err != nil {
		t.Fatalf("IDFromCookieValue error: %v", err)
	}
	if gotID != wantRedisKey {
		t.Fatalf("Redis key mismatch:\n got  %q\n want %q", gotID, wantRedisKey)
	}

	var sess Session
	if err := json.Unmarshal([]byte(rustJSON), &sess); err != nil {
		t.Fatalf("unmarshal Rust session JSON: %v", err)
	}
	var user struct {
		UserID int32 `json:"user_id"`
	}
	ok, err := sess.Get("user", &user)
	if err != nil || !ok {
		t.Fatalf("Get user failed: ok=%v err=%v", ok, err)
	}
	if user.UserID != 42 {
		t.Fatalf("expected user_id=42, got %d", user.UserID)
	}
}
