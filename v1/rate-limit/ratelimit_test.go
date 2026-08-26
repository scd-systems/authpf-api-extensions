package ratelimit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/scd-systems/authpf-api/pkg/authpf"
	"github.com/scd-systems/authpf-api/pkg/config"
	"github.com/scd-systems/authpf-api/pkg/extension"
	"github.com/stretchr/testify/assert"
)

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

func TestValidateConfig_InvalidRate(t *testing.T) {
	_, err := validateConfig(map[string]any{"rate": -1})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'rate'")
}

func TestValidateConfig_InvalidRateType(t *testing.T) {
	_, err := validateConfig(map[string]any{"rate": "fast"})
	assert.Error(t, err)
}

func TestValidateConfig_InvalidBurst(t *testing.T) {
	_, err := validateConfig(map[string]any{"burst": 0})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'burst'")
}

func TestValidateConfig_InvalidBurstType(t *testing.T) {
	_, err := validateConfig(map[string]any{"burst": "high"})
	assert.Error(t, err)
}

// ---------- Init tests ----------

func TestRateLimit_DefaultConfig(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	err := ext.Init(ctx, nil)
	assert.NoError(t, err)
	assert.Equal(t, float64(10), ext.config.Rate)
	assert.Equal(t, 30, ext.config.Burst)
}

func TestRateLimit_CustomConfig(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	err := ext.Init(ctx, map[string]any{"rate": 5.0, "burst": 10})
	assert.NoError(t, err)
	assert.Equal(t, float64(5), ext.config.Rate)
	assert.Equal(t, 10, ext.config.Burst)
}

func TestRateLimit_Init_InvalidRate(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	err := ext.Init(ctx, map[string]any{"rate": -1})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'rate'")
}

func TestRateLimit_Init_InvalidBurst(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	err := ext.Init(ctx, map[string]any{"burst": 0})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid 'burst'")
}

func TestRateLimit_Name(t *testing.T) {
	ext := &rateLimit{}
	assert.Equal(t, "rate-limit", ext.Name())
}

// ---------- Middleware tests ----------

func TestRateLimit_Middleware_ReturnsMiddleware(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	assert.NoError(t, ext.Init(ctx, nil))
	mws := ext.Middleware()
	assert.Len(t, mws, 1)
}

func TestRateLimit_Middleware_AllowsRequest(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	assert.NoError(t, ext.Init(ctx, map[string]any{"rate": 100, "burst": 200}))

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	for _, mw := range ext.Middleware() {
		handler = mw(handler)
	}

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "ok", rec.Body.String())
}

func TestRateLimit_DenyHandler_ReturnsStructuredJSON(t *testing.T) {
	ext := &rateLimit{}
	ctx := extension.Context{
		Config: &config.ConfigFile{},
		DB:     authpf.New(),
		Logger: zerolog.Nop(),
	}
	assert.NoError(t, ext.Init(ctx, map[string]any{"rate": 1, "burst": 1}))

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	for _, mw := range ext.Middleware() {
		handler = mw(handler)
	}

	// First request succeeds
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Second request hits rate limit
	req = httptest.NewRequest(http.MethodGet, "/test", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)

	var body map[string]any
	err := json.Unmarshal(rec.Body.Bytes(), &body)
	assert.NoError(t, err)
	assert.Equal(t, "failed", body["status"])
	assert.Contains(t, body["message"], "rate limit")
}

// ---------- Helper tests ----------

func TestToFloat64(t *testing.T) {
	v, ok := toFloat64(10.5)
	assert.True(t, ok)
	assert.Equal(t, float64(10.5), v)
	v, ok = toFloat64(42)
	assert.True(t, ok)
	assert.Equal(t, float64(42), v)
	_, ok = toFloat64("abc")
	assert.False(t, ok)
}

func TestToInt(t *testing.T) {
	v, ok := toInt(10.9)
	assert.True(t, ok)
	assert.Equal(t, 10, v)
	v, ok = toInt(42)
	assert.True(t, ok)
	assert.Equal(t, 42, v)
	_, ok = toInt("abc")
	assert.False(t, ok)
}
