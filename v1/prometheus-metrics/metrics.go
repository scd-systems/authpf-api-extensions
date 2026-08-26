// Package prometheusmetrics provides a /metrics route that exposes
// the current number of active anchors and configured users
// in Prometheus text format for scraping.
//
// Usage:
//
//	cmd/main.go
//	import _ "github.com/scd-systems/authpf-api/examples/extension/prometheus-metrics"
//
//	authpf-api.conf
//	extensions:
//	  - name: prometheus-metrics
package prometheusmetrics

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/scd-systems/authpf-api/pkg/authpf"
	"github.com/scd-systems/authpf-api/pkg/config"
	"github.com/scd-systems/authpf-api/pkg/extension"
)

const (
	name        = "prometheus-metrics"
	version     = "1.0.0"
	ext_version = 1
)

func init() {
	extension.Register(name, func() extension.Extension {
		return &metrics{}
	})
}

type metrics struct {
	db  authpf.ReadOnlyAnchorsDB
	cfg *config.ConfigFile
}

func (m *metrics) Name() string          { return name }
func (m *metrics) Version() string       { return version }
func (m *metrics) InterfaceVersion() int { return ext_version }

func (m *metrics) Init(ctx extension.Context, cfg map[string]any) error {
	m.db = ctx.DB
	m.cfg = ctx.Config
	ctx.Logger.Info().Msg("prometheus-metrics: /metrics route registered")
	return nil
}

func (m *metrics) Routes() []extension.Route {
	return []extension.Route{
		{Method: "GET", Path: "/metrics", Handler: m.handleMetrics},
	}
}

func (m *metrics) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var sb strings.Builder

	// Active anchors count
	anchorCount := m.db.Len()
	fmt.Fprintf(&sb, "# HELP authpf_active_anchors Number of currently active anchors\n")
	fmt.Fprintf(&sb, "# TYPE authpf_active_anchors gauge\n")
	fmt.Fprintf(&sb, "authpf_active_anchors %d\n\n", anchorCount)

	// Configured users count
	userCount := len(m.cfg.Rbac.Users)
	fmt.Fprintf(&sb, "# HELP authpf_configured_users Number of configured RBAC users\n")
	fmt.Fprintf(&sb, "# TYPE authpf_configured_users gauge\n")
	fmt.Fprintf(&sb, "authpf_configured_users %d\n\n", userCount)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sb.String()))
}
