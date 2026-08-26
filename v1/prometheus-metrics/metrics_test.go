package prometheusmetrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/scd-systems/authpf-api/pkg/authpf"
	"github.com/scd-systems/authpf-api/pkg/config"
	"github.com/scd-systems/authpf-api/pkg/extension"
)

func TestMetrics_Handler_ReturnsPrometheusFormat(t *testing.T) {
	m := &metrics{}

	db := authpf.New()
	cfg := &config.ConfigFile{
		Rbac: config.ConfigFileRbac{
			Users: map[string]config.ConfigFileRbacUsers{
				"admin":  {Role: "admin", UserIP: "10.0.0.1", UserID: 1000},
				"tester": {Role: "user", UserIP: "10.0.0.2", UserID: 1001},
			},
		},
	}

	ctx := extension.Context{Config: cfg, DB: db}
	if err := m.Init(ctx, nil); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.handleMetrics(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	body := rec.Body.String()

	if !strings.Contains(body, "# HELP authpf_active_anchors") {
		t.Error("missing # HELP authpf_active_anchors")
	}
	if !strings.Contains(body, "# TYPE authpf_active_anchors gauge") {
		t.Error("missing # TYPE authpf_active_anchors gauge")
	}
	if !strings.Contains(body, "authpf_active_anchors 0") {
		t.Error("missing authpf_active_anchors 0")
	}
	if !strings.Contains(body, "authpf_configured_users 2") {
		t.Error("missing authpf_configured_users 2")
	}
}

func TestMetrics_Handler_ActiveAnchorsCount(t *testing.T) {
	m := &metrics{}

	db := authpf.New()
	anchor, _ := authpf.SetAnchor("testuser", "1h", "10.0.0.1", 1000, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC))
	db.Add(anchor)

	cfg := &config.ConfigFile{
		Rbac: config.ConfigFileRbac{
			Users: map[string]config.ConfigFileRbacUsers{
				"testuser": {Role: "user", UserID: 1000},
			},
		},
	}

	ctx := extension.Context{Config: cfg, DB: db}
	if err := m.Init(ctx, nil); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.handleMetrics(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "authpf_active_anchors 1") {
		t.Errorf("expected authpf_active_anchors 1, got:\n%s", body)
	}
}

func TestMetrics_Routes(t *testing.T) {
	m := &metrics{}
	routes := m.Routes()
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if routes[0].Method != "GET" {
		t.Errorf("expected GET, got %s", routes[0].Method)
	}
	if routes[0].Path != "/metrics" {
		t.Errorf("expected /metrics, got %s", routes[0].Path)
	}
}
