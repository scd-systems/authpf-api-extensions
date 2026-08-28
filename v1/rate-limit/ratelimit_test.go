package ratelimit

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/rs/zerolog"
	"github.com/scd-systems/authpf-api/pkg/authpf"
	"github.com/scd-systems/authpf-api/pkg/config"
	"github.com/scd-systems/authpf-api/pkg/extension"
	"github.com/stretchr/testify/assert"
)

// ---------- mock ReadOnlyAnchorsDB ----------

type mockDB struct{}

func (m *mockDB) Get(_ string) *authpf.AuthPFAnchor { return nil }
func (m *mockDB) Len() int                          { return 0 }
func (m *mockDB) Range(_ func(*authpf.AuthPFAnchor) bool)       {}
func (m *mockDB) IsActivated(_ string) bool          { return false }
func (m *mockDB) Snapshot() map[string]*authpf.AuthPFAnchor { return nil }

func newTestCtx(e *echo.Echo) extension.Context {
	return extension.Context{
		Config: &config.ConfigFile{},
		DB:     &mockDB{},
		Logger: zerolog.Nop(),
		Echo:   e,
	}
}

// ---------- validateConfig tests ----------

func TestValidateConfig_NilConfig(t *testing.T) {
	cfg, err := validateConfig(nil)
	assert.NoError(t, err)
	assert.Equal(t, float64(10), cfg.Rate)
	assert.Equal(t, 30, cfg.Burst)
}

func TestValidateConfig_EmptyConfig(t *testing.T) {
	cfg, err := validateConfig(map[string]any{})
	assert.NoError(t, err)
	assert.Equal(t, float64(10), cfg.Rate)
	assert.Equal(t, 30, cfg.Burst)
}

func TestValidateConfig_CustomRate(t *testing.T) {
	cfg, err := validateConfig(map[string]any{"rate": 5.0})
	assert.NoError(t, err)
	assert.Equal(t, float64(5), cfg.Rate)
}

func TestValidateConfig_CustomBurst(t *testing.T) {
	cfg, err := validateConfig(map[string]any{"burst": 50})
	assert.NoError(t, err)
	assert.Equal(t, 50, cfg.Burst)
}

func TestValidateConfig_CustomExpiresIn(t *testing.T) {
	cfg, err := validateConfig(map[string]any{"expiresIn": "5m"})
	assert.NoError(t, err)
	assert.Equal(t, 5*time.Minute, cfg.ExpiresIn)
}

func TestValidateConfig_InvalidRate(t *testing.T) {
	_, err := validateConfig(map[string]any{"rate": -1})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'rate'")
}

func TestValidateConfig_InvalidBurst(t *testing.T) {
	_, err := validateConfig(map[string]any{"burst": 0})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'burst'")
}

// ---------- Init tests ----------

func TestRateLimit_DefaultConfig(t *testing.T) {
	ext := &rateLimit{}
	e := echo.New()
	err := ext.Init(newTestCtx(e), nil)
	assert.NoError(t, err)
	assert.Equal(t, float64(10), ext.config.Rate)
	assert.Equal(t, 30, ext.config.Burst)
}

func TestRateLimit_CustomConfig(t *testing.T) {
	ext := &rateLimit{}
	e := echo.New()
	err := ext.Init(newTestCtx(e), map[string]any{"rate": 5.0, "burst": 10})
	assert.NoError(t, err)
	assert.Equal(t, float64(5), ext.config.Rate)
	assert.Equal(t, 10, ext.config.Burst)
}

func TestRateLimit_Init_InvalidRate(t *testing.T) {
	ext := &rateLimit{}
	e := echo.New()
	err := ext.Init(newTestCtx(e), map[string]any{"rate": -1})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'rate'")
}

func TestRateLimit_Init_InvalidBurst(t *testing.T) {
	ext := &rateLimit{}
	e := echo.New()
	err := ext.Init(newTestCtx(e), map[string]any{"burst": 0})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'burst'")
}

func TestRateLimit_NoEcho(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     &mockDB{},
		Logger: zerolog.Nop(),
		Echo:   nil,
	}
	err := ext.Init(ctx, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "echo instance not available")
}

func TestRateLimit_Name(t *testing.T) {
	ext := &rateLimit{}
	assert.Equal(t, "rate-limit", ext.Name())
}

// ---------- Echo middleware tests ----------

func TestRateLimit_AllowsRequest(t *testing.T) {
	ext := &rateLimit{}
	e := echo.New()
	assert.NoError(t, ext.Init(newTestCtx(e), map[string]any{"rate": 100, "burst": 200}))

	e.GET("/test", func(c *echo.Context) error {
		return c.String(200, "ok")
	})

	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	assert.Equal(t, 200, rec.Code)
	assert.Equal(t, "ok", rec.Body.String())
}

func TestRateLimit_DeniesExcessRequests(t *testing.T) {
	ext := &rateLimit{}
	e := echo.New()
	assert.NoError(t, ext.Init(newTestCtx(e), map[string]any{"rate": 1, "burst": 1}))

	e.GET("/test", func(c *echo.Context) error {
		return c.String(200, "ok")
	})

	// First request succeeds
	req := httptest.NewRequest("GET", "/test", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	assert.Equal(t, 200, rec.Code)

	// Second request hits rate limit
	req = httptest.NewRequest("GET", "/test", nil)
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	assert.Equal(t, 429, rec.Code)

	var body map[string]any
	err := json.Unmarshal(rec.Body.Bytes(), &body)
	assert.NoError(t, err)
	assert.Equal(t, "failed", body["status"])
	assert.Contains(t, body["message"], "rate limit")
}

// ---------- Helper tests ----------

func TestAsFloat(t *testing.T) {
	v, ok := asFloat(10.5)
	assert.True(t, ok)
	assert.Equal(t, float64(10.5), v)
	v, ok = asFloat(42)
	assert.True(t, ok)
	assert.Equal(t, float64(42), v)
	_, ok = asFloat("abc")
	assert.False(t, ok)
}
