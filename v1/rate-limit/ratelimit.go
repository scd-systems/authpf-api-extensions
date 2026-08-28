// Package ratelimit provides a global rate-limiting extension using
// Echo's built-in middleware.RateLimiter.
//
// Usage:
//
//	cmd/main.go
//	import _ "github.com/scd-systems/authpf-api-extensions/v1/rate-limit"
//
//	authpf-api.conf
//	extensions:
//	  - name: rate-limit
//	    config:
//	      rate: 10  # requests per second (default: 10)
package ratelimit

import (
	"fmt"
	"net/http"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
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
}

func (r *rateLimit) Name() string          { return name }
func (r *rateLimit) Version() string       { return version }
func (r *rateLimit) InterfaceVersion() int { return ext_version }

// Init validates config and registers Echo's RateLimiter middleware.
func (r *rateLimit) Init(ctx extension.Context, cfg map[string]any) error {
	r.logger = ctx.Logger

	var err error
	r.config, err = validateConfig(cfg)
	if err != nil {
		return err
	}

	e, ok := ctx.Framework.(*echo.Echo)
	if !ok {
		return fmt.Errorf("rate-limit: echo instance not available in extension context")
	}

	store := middleware.NewRateLimiterMemoryStoreWithConfig(
		middleware.RateLimiterMemoryStoreConfig{
			Rate:      r.config.Rate,
			Burst:     r.config.Burst,
			ExpiresIn: r.config.ExpiresIn,
		},
	)

	e.Use(middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		Store: store,
		DenyHandler: func(c *echo.Context, _ string, _ error) error {
			return c.JSON(http.StatusTooManyRequests, map[string]any{
				"status":  "failed",
				"message": "rate limit exceeded, try again later",
			})
		},
	}))

	r.logger.Info().
		Float64("rate", r.config.Rate).
		Int("burst", r.config.Burst).
		Msg("ratelimit: global rate limiter configured")

	return nil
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

	if f, ok := asFloat(cfg["rate"]); ok {
		if f <= 0 {
			return result, fmt.Errorf("invalid 'rate': must be positive, got %v", cfg["rate"])
		}
		result.Rate = f
	}
	if f, ok := asFloat(cfg["burst"]); ok {
		if f <= 0 {
			return result, fmt.Errorf("invalid 'burst': must be positive, got %v", cfg["burst"])
		}
		result.Burst = int(f)
	}
	if s, ok := cfg["expiresIn"].(string); ok {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			result.ExpiresIn = d
		}
	}

	return result, nil
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}
