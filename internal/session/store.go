package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"lukechampine.com/blake3"
)

const cookieRandomBytes = 64

// Session matches the exact JSON payload serialized by Rust async-session 3.0.0.
type Session struct {
	ID     string            `json:"id"`
	Expiry *time.Time        `json:"expiry,omitempty"`
	Data   map[string]string `json:"data"`
}

func (s *Session) Set(key string, val any) error {
	if s.Data == nil {
		s.Data = make(map[string]string)
	}
	b, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s.Data[key] = string(b)
	return nil
}

func (s *Session) Get(key string, dest any) (bool, error) {
	if s.Data == nil {
		return false, nil
	}
	raw, ok := s.Data[key]
	if !ok {
		return false, nil
	}
	if err := json.Unmarshal([]byte(raw), dest); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Session) IsExpired(now time.Time) bool {
	return s.Expiry != nil && !s.Expiry.After(now)
}

// IDFromCookieValue matches async-session 3.0.0 Session::id_from_cookie_value:
// base64.StdEncoding.EncodeToString(blake3.Sum256(base64.StdEncoding.DecodeString(cookie))).
func IDFromCookieValue(cookieValue string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(cookieValue)
	if err != nil {
		return "", err
	}
	sum := blake3.Sum256(decoded)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

type Store struct {
	rdb *redis.Client
}

func NewStore(rdb *redis.Client) *Store {
	return &Store{rdb: rdb}
}

func (st *Store) Create(ctx context.Context, values map[string]any, ttl time.Duration) (string, error) {
	rawCookie := make([]byte, cookieRandomBytes)
	if _, err := rand.Read(rawCookie); err != nil {
		return "", fmt.Errorf("generate session cookie: %w", err)
	}
	cookieValue := base64.StdEncoding.EncodeToString(rawCookie)
	sum := blake3.Sum256(rawCookie)
	id := base64.StdEncoding.EncodeToString(sum[:])

	expiry := time.Now().UTC().Add(ttl)
	sess := &Session{
		ID:     id,
		Expiry: &expiry,
		Data:   make(map[string]string, len(values)),
	}
	for k, v := range values {
		if err := sess.Set(k, v); err != nil {
			return "", err
		}
	}

	payload, err := json.Marshal(sess)
	if err != nil {
		return "", err
	}
	if err := st.rdb.Set(ctx, id, payload, ttl).Err(); err != nil {
		return "", err
	}
	return cookieValue, nil
}

func (st *Store) Load(ctx context.Context, cookieValue string) (*Session, error) {
	id, err := IDFromCookieValue(cookieValue)
	if err != nil {
		return nil, nil
	}
	raw, err := st.rdb.Get(ctx, id).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sess Session
	if err := json.Unmarshal([]byte(raw), &sess); err != nil {
		return nil, err
	}
	if sess.IsExpired(time.Now().UTC()) {
		return nil, nil
	}
	return &sess, nil
}

func (st *Store) Destroy(ctx context.Context, cookieValue string) error {
	id, err := IDFromCookieValue(cookieValue)
	if err != nil {
		return nil
	}
	return st.rdb.Del(ctx, id).Err()
}

func (st *Store) Update(ctx context.Context, cookieValue string, values map[string]any, ttl time.Duration) error {
	id, err := IDFromCookieValue(cookieValue)
	if err != nil {
		return err
	}
	expiry := time.Now().UTC().Add(ttl)
	sess := &Session{
		ID:     id,
		Expiry: &expiry,
		Data:   make(map[string]string, len(values)),
	}
	for k, v := range values {
		if err := sess.Set(k, v); err != nil {
			return err
		}
	}
	payload, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	return st.rdb.Set(ctx, id, payload, ttl).Err()
}
