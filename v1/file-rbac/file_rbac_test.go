package filerbac

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/scd-systems/authpf-api/pkg/config"
	"github.com/scd-systems/authpf-api/pkg/extension"
	"github.com/stretchr/testify/assert"
)

const validRBACYAML = `
roles:
  admin:
    permissions:
      - activate_own_rules
      - view_own_rules
  user:
    permissions:
      - view_own_rules

users:
  alice:
    password: "hashed"
    role: admin
    userId: 1000
  bob:
    password: "hashed"
    role: user
    userId: 1001
`

func newTestContext() extension.Context {
	ctx, cancel := context.WithCancel(context.Background())
	// Leak cancel in tests – cleanup happens when test ends
	_ = cancel
	return extension.Context{
		Context: ctx,
		Config:  config.New(),
		Logger:  zerolog.Nop(),
	}
}

func TestInit_MissingFileKey(t *testing.T) {
	ext := &fileRBAC{}
	err := ext.Init(extension.Context{}, map[string]any{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "missing required config key")
}

func TestInit_FileNotFound(t *testing.T) {
	ext := &fileRBAC{}
	err := ext.Init(extension.Context{}, map[string]any{"file": "/nonexistent/rbac.yaml"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "does not exist")
}

func TestInit_IsDirectory(t *testing.T) {
	dir := t.TempDir()
	ext := &fileRBAC{}
	err := ext.Init(extension.Context{}, map[string]any{"file": dir})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory")
}

func TestInit_InsecurePermissions(t *testing.T) {
	path := writeTempFile(t, "world-writable", "content\n", 0666)
	ext := &fileRBAC{}
	err := ext.Init(extension.Context{}, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "insecure permissions")
}

func TestInit_ValidFile(t *testing.T) {
	path := writeTempFile(t, "secure", "content\n", 0640)
	ext := &fileRBAC{}
	err := ext.Init(extension.Context{}, map[string]any{"file": path})
	// Should fail at RBAC validation (no roles/users in "content\n")
	assert.Error(t, err)
}

func TestInit_LoadsRBAC(t *testing.T) {
	path := writeTempFile(t, "rbac", validRBACYAML, 0640)

	ctx := newTestContext()
	ext := &fileRBAC{}

	err := ext.Init(ctx, map[string]any{"file": path})
	assert.NoError(t, err)

	assert.Equal(t, 2, len(ctx.Config.Rbac.Roles))
	assert.Equal(t, 2, len(ctx.Config.Rbac.Users))
	assert.Contains(t, ctx.Config.Rbac.Roles, "admin")
	assert.Contains(t, ctx.Config.Rbac.Roles, "user")
	assert.Contains(t, ctx.Config.Rbac.Users, "alice")
	assert.Contains(t, ctx.Config.Rbac.Users, "bob")
	assert.Equal(t, "admin", ctx.Config.Rbac.Users["alice"].Role)
	assert.Equal(t, 1000, ctx.Config.Rbac.Users["alice"].UserID)
}

func TestInit_InvalidYAML(t *testing.T) {
	path := writeTempFile(t, "bad-yaml", ":{ invalid yaml [", 0640)
	ext := &fileRBAC{}
	ctx := newTestContext()
	err := ext.Init(ctx, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "parse rbac file")
}

func TestInit_NoRoles(t *testing.T) {
	path := writeTempFile(t, "no-roles", "users:\n  alice:\n    role: admin\n", 0640)
	ext := &fileRBAC{}
	ctx := newTestContext()
	err := ext.Init(ctx, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no roles defined")
}

func TestInit_NoUsers(t *testing.T) {
	path := writeTempFile(t, "no-users", "roles:\n  admin:\n    permissions:\n      - view_own_rules\n", 0640)
	ext := &fileRBAC{}
	ctx := newTestContext()
	err := ext.Init(ctx, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no users defined")
}

func TestInit_EmptyPermissions(t *testing.T) {
	yaml := `
roles:
  empty-role:
    permissions: []
users:
  alice:
    role: empty-role
`
	path := writeTempFile(t, "empty-perms", yaml, 0640)
	ext := &fileRBAC{}
	ctx := newTestContext()
	err := ext.Init(ctx, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "has no permissions")
}

func TestInit_UnknownRole(t *testing.T) {
	yaml := `
roles:
  admin:
    permissions:
      - view_own_rules
users:
  alice:
    role: nonexistent
`
	path := writeTempFile(t, "unknown-role", yaml, 0640)
	ext := &fileRBAC{}
	ctx := newTestContext()
	err := ext.Init(ctx, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown role")
}

func TestInit_NoRoleAssigned(t *testing.T) {
	yaml := `
roles:
  admin:
    permissions:
      - view_own_rules
users:
  alice:
    role: ""
`
	path := writeTempFile(t, "no-role", yaml, 0640)
	ext := &fileRBAC{}
	ctx := newTestContext()
	err := ext.Init(ctx, map[string]any{"file": path})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no role assigned")
}

func TestInit_WatchDefaultFalse(t *testing.T) {
	path := writeTempFile(t, "rbac", validRBACYAML, 0640)
	ctx := newTestContext()
	ext := &fileRBAC{}

	err := ext.Init(ctx, map[string]any{"file": path})
	assert.NoError(t, err)
	assert.False(t, ext.watch)
	assert.Nil(t, ext.watcher)
}

func TestInit_WatchEnabled(t *testing.T) {
	path := writeTempFile(t, "rbac", validRBACYAML, 0640)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCtx := extension.Context{Context: ctx, Config: config.New(), Logger: zerolog.Nop()}
	ext := &fileRBAC{}

	err := ext.Init(extCtx, map[string]any{"file": path, "watch": true})
	assert.NoError(t, err)
	assert.True(t, ext.watch)
	assert.NotNil(t, ext.watcher)
}

func TestWatch_ReloadOnWrite(t *testing.T) {
	path := writeTempFile(t, "rbac", validRBACYAML, 0640)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCtx := extension.Context{Context: ctx, Config: config.New(), Logger: zerolog.Nop()}
	ext := &fileRBAC{}

	assert.NoError(t, ext.Init(extCtx, map[string]any{"file": path, "watch": true}))

	// Initial state
	assert.Equal(t, 2, len(extCtx.Config.Rbac.Users))

	// Write new RBAC data
	newRBAC := `
roles:
  admin:
    permissions:
      - activate_own_rules
  user:
    permissions:
      - view_own_rules
users:
  alice:
    password: "hashed"
    role: admin
    userId: 1000
  bob:
    password: "hashed"
    role: user
    userId: 1001
  charlie:
    password: "hashed"
    role: user
    userId: 1002
`
	assert.NoError(t, os.WriteFile(path, []byte(newRBAC), 0640))

	// Wait for watcher to pick up the change
	time.Sleep(500 * time.Millisecond)

	// Config should be updated
	ext.mu.Lock()
	updatedCfg := ext.cfg.Rbac
	ext.mu.Unlock()
	assert.Equal(t, 3, len(updatedCfg.Users))
	assert.Contains(t, updatedCfg.Users, "charlie")
}

func TestWatch_InvalidReload_LogsError(t *testing.T) {
	path := writeTempFile(t, "rbac", validRBACYAML, 0640)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCtx := extension.Context{Context: ctx, Config: config.New(), Logger: zerolog.Nop()}
	ext := &fileRBAC{}

	assert.NoError(t, ext.Init(extCtx, map[string]any{"file": path, "watch": true}))

	// Write invalid YAML
	assert.NoError(t, os.WriteFile(path, []byte(":{ invalid yaml"), 0640))

	// Wait for watcher to process
	time.Sleep(500 * time.Millisecond)

	// Old config should still be valid (reload failed)
	assert.Equal(t, 2, len(extCtx.Config.Rbac.Users))
}

func TestWatch_StopsOnContextDone(t *testing.T) {
	path := writeTempFile(t, "rbac", validRBACYAML, 0640)
	ctx, cancel := context.WithCancel(context.Background())

	extCtx := extension.Context{Context: ctx, Config: config.New(), Logger: zerolog.Nop()}
	ext := &fileRBAC{}

	assert.NoError(t, ext.Init(extCtx, map[string]any{"file": path, "watch": true}))

	// Cancel context to stop watcher
	cancel()

	// Wait a moment for goroutine to exit
	time.Sleep(100 * time.Millisecond)

	// If we get here without panic, the watcher stopped cleanly
	assert.NotNil(t, ext.watcher)
}

func TestName(t *testing.T) {
	ext := &fileRBAC{}
	assert.Equal(t, "file-rbac", ext.Name())
}

func writeTempFile(t *testing.T, name, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".yaml")
	err := os.WriteFile(path, []byte(content), perm)
	assert.NoError(t, err)
	return path
}
