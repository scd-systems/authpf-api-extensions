// Package ratelimit provides a global rate-limiting extension using
// a simple token-bucket algorithm with stdlib http.Handler middleware.
//
// Usage:
//
//	cmd/main.go
//	import _ "github.com/scd-systems/authpf-api/examples/extension/ratelimit"
//
//	authpf-api.conf
//	extensions:
//	  - name: rate-limit
//	    config:
//	      rate: 10        # requests per second (default: 10)
//	      burst: 30       # burst allowance (default: 30)
//	      expiresIn: 10m  # stale entry cleanup interval (default: 10m)
package ratelimit

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/scd-systems/authpf-api/pkg/extension"
)

const (
	name        = "rate-limit"
	version     = "1.0.1"
	ext_version = 1
)

func init() {
	extension.Register(name, func() extension.Extension {
		return &rateLimit{}
	})
}

type rateLimit struct {
	logger zerolog.Logger
	config rateLimiterConfig
	store  *tokenBucketStore
}

func (r *rateLimit) Name() string          { return name }
func (r *rateLimit) Version() string       { return version }
func (r *rateLimit) InterfaceVersion() int { return ext_version }

// Init validates config and initializes the rate limiter.
func (r *rateLimit) Init(ctx extension.Context, cfg map[string]any) error {
	r.logger = ctx.Logger

	var err error
	r.config, err = validateConfig(cfg)
	if err != nil {
		return err
	}

	r.store = newTokenBucketStore(r.config.Rate, r.config.Burst, r.config.ExpiresIn)

	r.logger.Info().
		Float64("rate", r.config.Rate).
		Int("burst", r.config.Burst).
		Dur("expiresIn", r.config.ExpiresIn).
		Msg("ratelimit: global rate limiter configured")

	return nil
}

// Middleware returns the rate limiting middleware.
func (r *rateLimit) Middleware() []func(http.Handler) http.Handler {
	return []func(http.Handler) http.Handler{r.limitMiddleware()}
}

func (r *rateLimit) limitMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ip := extractIP(req)
			if !r.store.Allow(ip) {
				r.logger.Warn().Str("ip", ip).Msg("rate limit exceeded")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":  "failed",
					"message": "rate limit exceeded, try again later",
				})
				return
			}
			next.ServeHTTP(w, req)
		})
	}
}

// extractIP returns the client IP from the request.
func extractIP(req *http.Request) string {
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		return xff
	}
	if xri := req.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

// ---------- Config ----------

type rateLimiterConfig struct {
	Rate      float64
	Burst     int
	ExpiresIn time.Duration
}

func validateConfig(cfg map[string]any) (rateLimiterConfig, error) {
	result := rateLimiterConfig{
		Rate:      10,
		Burst:     30,
		ExpiresIn: 10 * time.Minute,
	}

	if cfg == nil {
		return result, nil
	}

	if rateVal, ok := cfg["rate"]; ok {
		f, err := parseFloat(rateVal)
		if err != nil {
			return result, fmt.Errorf("invalid 'rate': %w", err)
		}
		result.Rate = f
	}

	if burstVal, ok := cfg["burst"]; ok {
		i, err := parseInt(burstVal)
		if err != nil {
			return result, fmt.Errorf("invalid 'burst': %w", err)
		}
		result.Burst = i
	}

	if expiresInVal, ok := cfg["expiresIn"]; ok {
		if s, ok := expiresInVal.(string); ok {
			if d, err := time.ParseDuration(s); err == nil && d > 0 {
				result.ExpiresIn = d
			}
		}
	}

	return result, nil
}

func parseFloat(v any) (float64, error) {
	f, ok := toFloat64(v)
	if !ok {
		return 0, fmt.Errorf("must be a number, got %T", v)
	}
	if f <= 0 {
		return 0, fmt.Errorf("must be positive, got %v", v)
	}
	return f, nil
}

func parseInt(v any) (int, error) {
	i, ok := toInt(v)
	if !ok {
		return 0, fmt.Errorf("must be an integer, got %T", v)
	}
	if i <= 0 {
		return 0, fmt.Errorf("must be positive, got %v", v)
	}
	return i, nil
}

func toFloat64(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	default:
		return 0, false
	}
}

func toInt(v any) (int, bool) {
	switch val := v.(type) {
	case float64:
		return int(val), true
	case int:
		return val, true
	case int64:
		return int(val), true
	default:
		return 0, false
	}
}

// ---------- Token Bucket Store ----------

type bucket struct {
	tokens float64
	last   time.Time
}

type tokenBucketStore struct {
	mu        sync.Mutex
	rate      float64
	burst     int
	entries   map[string]*bucket
	expiresIn time.Duration
}

func newTokenBucketStore(rate float64, burst int, expiresIn time.Duration) *tokenBucketStore {
	return &tokenBucketStore{
		rate:      rate,
		burst:     burst,
		entries:   make(map[string]*bucket),
		expiresIn: expiresIn,
	}
}

func (s *tokenBucketStore) Allow(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	b, exists := s.entries[ip]
	if !exists {
		s.entries[ip] = &bucket{tokens: float64(s.burst) - 1, last: now}
		return true
	}

	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * s.rate
	if b.tokens > float64(s.burst) {
		b.tokens = float64(s.burst)
	}
	b.last = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
