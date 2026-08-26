// Package filerbac provides an extension that loads RBAC users and roles
// from an external YAML file instead of the main config. Supports hot-reload
// via fsnotify file watcher.
//
// Usage:
//
//	cmd/main.go
//	import _ "github.com/scd-systems/authpf-api/examples/extension/file-rbac"
//
//	authpf-api.conf
//	extensions:
//	  - name: file-rbac
//	    config:
//	      file: /usr/local/etc/authpf-api/rbac.yaml
//	      watch: true  # enable file watcher (default: false)
package filerbac

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog"
	"github.com/scd-systems/authpf-api/pkg/config"
	"github.com/scd-systems/authpf-api/pkg/extension"
	yaml "gopkg.in/yaml.v3"
)

const (
	name        = "file-rbac"
	version     = "1.1.0"
	ext_version = 1
)

func init() {
	extension.Register(name, func() extension.Extension {
		return &fileRBAC{}
	})
}

type fileRBAC struct {
	filePath string
	watch    bool
	cfg      *config.ConfigFile
	logger   zerolog.Logger
	watcher  *fsnotify.Watcher
	mu       sync.Mutex
}

func (f *fileRBAC) Name() string          { return name }
func (f *fileRBAC) Version() string       { return version }
func (f *fileRBAC) InterfaceVersion() int { return ext_version }

// Init validates the config file and loads RBAC data.
func (f *fileRBAC) Init(ctx extension.Context, cfg map[string]any) error {
	filePath, ok := cfg["file"].(string)
	if !ok || filePath == "" {
		return fmt.Errorf("missing required config key 'file' (path to RBAC YAML file)")
	}

	// Resolve to absolute path
	var err error
	filePath, err = filepath.Abs(filePath)
	if err != nil {
		return fmt.Errorf("cannot resolve file path: %w", err)
	}

	f.filePath = filePath
	watchVal, ok := cfg["watch"].(bool)
	f.watch = ok && watchVal
	f.cfg = ctx.Config
	f.logger = ctx.Logger

	if err := f.loadRBAC(); err != nil {
		return err
	}

	// Start file watcher if enabled
	if f.watch {
		w, err := fsnotify.NewWatcher()
		if err != nil {
			return fmt.Errorf("failed to create file watcher: %w", err)
		}

		dir := filepath.Dir(f.filePath)
		if err := w.Add(dir); err != nil {
			_ = w.Close()
			return fmt.Errorf("failed to watch directory %s: %w", dir, err)
		}

		f.watcher = w
		go f.watchLoop(ctx)

		f.logger.Info().
			Str("file", f.filePath).
			Msg("file-rbac: file watcher enabled")
	}

	return nil
}

// watchLoop monitors file system events and reloads RBAC on changes.
func (f *fileRBAC) watchLoop(ctx extension.Context) {
	defer func() { _ = f.watcher.Close() }()

	for {
		select {
		case <-ctx.Done():
			f.logger.Info().Msg("file-rbac: file watcher stopped")
			return
		case event, ok := <-f.watcher.Events:
			if !ok {
				return
			}
			// Only react to the RBAC file itself
			if event.Name != f.filePath {
				continue
			}
			if event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
				continue
			}

			f.logger.Info().
				Str("file", f.filePath).
				Str("event", event.Op.String()).
				Msg("file-rbac: file change detected, reloading...")

			if err := f.loadRBAC(); err != nil {
				f.logger.Error().
					Err(err).
					Str("file", f.filePath).
					Msg("file-rbac: failed to reload RBAC file")
			} else {
				f.logger.Info().
					Str("file", f.filePath).
					Msg("file-rbac: RBAC file reloaded successfully")
			}
		case err, ok := <-f.watcher.Errors:
			if !ok {
				return
			}
			f.logger.Error().
				Err(err).
				Msg("file-rbac: watcher error")
		}
	}
}

// loadRBAC reads and validates the RBAC file, then updates the server config.
func (f *fileRBAC) loadRBAC() error {
	info, err := os.Stat(f.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("rbac file does not exist: %s", f.filePath)
		}
		return fmt.Errorf("cannot access rbac file: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("rbac file path is a directory: %s", f.filePath)
	}
	perms := info.Mode().Perm()
	if perms&0037 != 0 {
		return fmt.Errorf("rbac file has insecure permissions: %o (group/other bits must not include write)", perms)
	}

	data, err := os.ReadFile(f.filePath)
	if err != nil {
		return fmt.Errorf("cannot read rbac file: %w", err)
	}

	var rbac config.ConfigFileRbac
	if err := yaml.Unmarshal(data, &rbac); err != nil {
		return fmt.Errorf("cannot parse rbac file: %w", err)
	}

	if err := f.validateRBAC(rbac); err != nil {
		return fmt.Errorf("rbac file validation failed: %w", err)
	}

	f.mu.Lock()
	f.cfg.Rbac = rbac
	f.mu.Unlock()

	f.logger.Info().
		Str("file", f.filePath).
		Int("roles", len(rbac.Roles)).
		Int("users", len(rbac.Users)).
		Msg("file-rbac: RBAC loaded from external file")

	return nil
}

// validateRBAC checks that the parsed RBAC data is consistent.
func (f *fileRBAC) validateRBAC(rbac config.ConfigFileRbac) error {
	if len(rbac.Roles) == 0 {
		return fmt.Errorf("no roles defined")
	}
	if len(rbac.Users) == 0 {
		return fmt.Errorf("no users defined")
	}
	for roleName, role := range rbac.Roles {
		if len(role.Permissions) == 0 {
			return fmt.Errorf("role %q has no permissions", roleName)
		}
	}
	for userName, user := range rbac.Users {
		if user.Role == "" {
			return fmt.Errorf("user %q has no role assigned", userName)
		}
		if _, exists := rbac.Roles[user.Role]; !exists {
			return fmt.Errorf("user %q references unknown role %q", userName, user.Role)
		}
	}
	return nil
}
