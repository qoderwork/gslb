// Package svc implements `gslb install` / `gslb uninstall` (root only),
// following ismad's self-install model with a state file and rollback.
package svc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gslb/internal/config"
)

const stateFile = "/etc/gslb/installed.json"

// InstallState is written at install time and read at uninstall time.
type InstallState struct {
	User        string    `json:"user"`
	Group       string    `json:"group,omitempty"`
	BinaryPath  string    `json:"binary_path"`
	ConfigPath  string    `json:"config_path"`
	WorkDir     string    `json:"work_dir"`
	LogDir      string    `json:"log_dir"`
	UnitName    string    `json:"unit_name"`
	InstalledAt time.Time `json:"installed_at"`
}

// Options controls install behaviour.
type Options struct {
	User       string
	Group      string
	ConfigPath string // SOURCE config path; never becomes the installed path
	BaseDir    string // directory holding the compiled binary (source)
	NoStart    bool
	NoEnable   bool
	CreateUser bool
}

// sysOps abstracts the host operations Install/Uninstall perform, so tests
// can drive them against a fake systemctl/userdb/temp paths. A nil field
// falls back to the real host behaviour.
type sysOps struct {
	// systemctl runs `systemctl <args...>`; returns combined output.
	systemctl func(args ...string) ([]byte, error)
	// userExists reports whether a local user exists.
	userExists func(user string) bool
	// createUser creates the system user (only called when CreateUser).
	createUser func(user string) error
	// geteuid returns the effective uid (root check).
	geteuid func() int
	// stateFile is the install state JSON path.
	stateFile string
	// unitDir is the systemd unit directory (usually /etc/systemd/system).
	unitDir string
	// systemdAvailable reports whether systemd is running on this host.
	systemdAvailable func() bool
}

func (s *sysOps) ctl(args ...string) ([]byte, error) {
	if s.systemctl != nil {
		return s.systemctl(args...)
	}
	return exec.Command("systemctl", args...).CombinedOutput()
}

func (s *sysOps) hasUser(user string) bool {
	if s.userExists != nil {
		return s.userExists(user)
	}
	return exec.Command("id", user).Run() == nil
}

func (s *sysOps) addUser(user string) error {
	if s.createUser != nil {
		return s.createUser(user)
	}
	cmd := exec.Command("useradd", "--system", "--home-dir", "/var/lib/gslb", "--shell", "/sbin/nologin", user)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create user %q: %w (%s)", user, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *sysOps) euid() int {
	if s.geteuid != nil {
		return s.geteuid()
	}
	return os.Geteuid()
}

func (s *sysOps) statePath() string {
	if s.stateFile != "" {
		return s.stateFile
	}
	return stateFile
}

func (s *sysOps) unitPath(unitName string) string {
	dir := s.unitDir
	if dir == "" {
		dir = "/etc/systemd/system"
	}
	return filepath.Join(dir, unitName)
}

func (s *sysOps) systemdReady() bool {
	if s.systemdAvailable != nil {
		return s.systemdAvailable()
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		_, err2 := exec.LookPath("systemctl")
		return err2 == nil
	}
	return true
}

func defaultOps() *sysOps { return &sysOps{} }

// CheckRoot returns an error if not running as root.
func CheckRoot() error { return checkRoot(defaultOps()) }

func checkRoot(ops *sysOps) error {
	if ops.euid() != 0 {
		self, err := os.Executable()
		if err != nil || self == "" {
			self = "gslb"
		}
		return fmt.Errorf("install/uninstall must run as root; use: sudo %s install", self)
	}
	return nil
}

// Install performs a full installation with rollback on failure.
func Install(cfg *config.Config, opt Options, stdout io.Writer) error {
	return installWith(defaultOps(), cfg, opt, stdout)
}

func installWith(ops *sysOps, cfg *config.Config, opt Options, stdout io.Writer) error {
	if err := checkRoot(ops); err != nil {
		return err
	}
	if opt.User != "" {
		cfg.Service.User = opt.User
	}
	if opt.Group != "" {
		cfg.Service.Group = opt.Group
	}
	if cfg.Service.User == "" {
		return errors.New("service.user must not be empty")
	}
	if !ops.systemdReady() {
		return errors.New("systemd is not available on this host")
	}
	if !ops.hasUser(cfg.Service.User) {
		if !opt.CreateUser {
			return fmt.Errorf("user %q does not exist; create it first, e.g.:\n  sudo useradd --system --home-dir /var/lib/gslb --shell /sbin/nologin %s", cfg.Service.User, cfg.Service.User)
		}
		if err := ops.addUser(cfg.Service.User); err != nil {
			return err
		}
	}

	srcBinary := filepath.Join(opt.BaseDir, "gslb")
	if opt.BaseDir == "" {
		srcBinary, _ = os.Executable()
	}
	if _, err := os.Stat(srcBinary); err != nil {
		return fmt.Errorf("source binary not found: %s (use --source-dir)", srcBinary)
	}

	unitPath := ops.unitPath(cfg.Service.UnitName)
	unitData, err := RenderUnit(cfg)
	if err != nil {
		return err
	}

	state := InstallState{
		User:        cfg.Service.User,
		Group:       cfg.Service.Group,
		BinaryPath:  cfg.Service.BinaryPath,
		ConfigPath:  cfg.Service.ConfigPath,
		WorkDir:     cfg.Service.WorkDir,
		LogDir:      cfg.Service.LogDir,
		UnitName:    cfg.Service.UnitName,
		InstalledAt: time.Now().UTC(),
	}

	rollback := &rollbackPlan{}
	defer func() {
		if rollback.failed {
			rollback.run(ops, stdout)
		}
	}()

	// 1. binary (skip self-copy: O_TRUNC would zero the running binary)
	if sameFile(srcBinary, cfg.Service.BinaryPath) {
		_, _ = fmt.Fprintf(stdout, "[INFO] Binary already at %s; skipping copy.\n", cfg.Service.BinaryPath)
	} else {
		if err := copyFile(srcBinary, cfg.Service.BinaryPath, 0o755); err != nil {
			rollback.failed = true
			return fmt.Errorf("install binary: %w", err)
		}
		rollback.addRemove(cfg.Service.BinaryPath)
	}
	_ = os.Chmod(cfg.Service.BinaryPath, 0o755)

	// 2. config: never overwrite an existing installed config. Stage the
	// NEW source config as .new (0640, service-owned) so an upgrade never
	// leaves a world-readable copy of an inline TSIG key.
	cfgData, err := newConfigData(cfg, opt)
	if err != nil {
		rollback.failed = true
		return err
	}
	if _, err := os.Stat(cfg.Service.ConfigPath); err == nil {
		newPath := cfg.Service.ConfigPath + ".new"
		if err := os.WriteFile(newPath, cfgData, 0o640); err != nil {
			rollback.failed = true
			return fmt.Errorf("stage new config: %w", err)
		}
		rollback.addRemove(newPath)
		if err := chownTo(newPath, cfg.Service.User, cfg.Service.Group, 0o640); err != nil {
			_, _ = fmt.Fprintf(stdout, "[WARN] chown %s failed: %v\n", newPath, err)
		}
		_, _ = fmt.Fprintf(stdout, "[WARN] Config exists at %s; kept as-is (new template: %s)\n",
			cfg.Service.ConfigPath, newPath)
	} else {
		if err := os.MkdirAll(filepath.Dir(cfg.Service.ConfigPath), 0o755); err != nil {
			rollback.failed = true
			return err
		}
		if err := os.WriteFile(cfg.Service.ConfigPath, cfgData, 0o640); err != nil {
			rollback.failed = true
			return fmt.Errorf("write config: %w", err)
		}
		rollback.addRemove(cfg.Service.ConfigPath)
	}
	// Normalize the ACTIVE config on every install/upgrade: it may pre-date
	// this installer, carry a stale owner after a service-user recreation, or
	// hold an inline TSIG key with a loose mode. The staged .new file is
	// normalized separately above. Best-effort like the other chown steps.
	if err := chownTo(cfg.Service.ConfigPath, cfg.Service.User, cfg.Service.Group, 0o640); err != nil {
		_, _ = fmt.Fprintf(stdout, "[WARN] chown config failed: %v\n", err)
	}

	// 3. runtime dirs
	for _, dir := range []string{state.WorkDir, filepath.Join(state.WorkDir, "state"), state.LogDir} {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			rollback.failed = true
			return fmt.Errorf("create dir %s: %w", dir, err)
		}
		if err := chownTo(dir, state.User, state.Group, 0o750); err != nil {
			_, _ = fmt.Fprintf(stdout, "[WARN] chown %s failed: %v\n", dir, err)
		}
	}

	// 4. unit: back up existing
	if _, err := os.Stat(unitPath); err == nil {
		backup := BackupName(unitPath, time.Now())
		if err := copyFile(unitPath, backup, 0o644); err != nil {
			rollback.failed = true
			return err
		}
		rollback.addRestore(unitPath)
		rollback.addRemove(backup)
		_, _ = fmt.Fprintf(stdout, "[INFO] Existing unit backed up: %s\n", backup)
	} else {
		rollback.addRemove(unitPath)
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		rollback.failed = true
		return fmt.Errorf("create unit dir: %w", err)
	}
	if err := os.WriteFile(unitPath, unitData, 0o644); err != nil {
		rollback.failed = true
		return fmt.Errorf("write unit: %w", err)
	}

	// 5. state file
	statePath := ops.statePath()
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		rollback.failed = true
		return err
	}
	stateData, _ := json.MarshalIndent(state, "", "  ")
	if err := os.WriteFile(statePath, append(stateData, '\n'), 0o600); err != nil {
		rollback.failed = true
		return fmt.Errorf("write state file: %w", err)
	}
	rollback.addRemove(statePath)

	// 6. systemctl
	if err := ops.runCtl(stdout, "daemon-reload"); err != nil {
		rollback.failed = true
		return err
	}
	if !opt.NoEnable {
		if err := ops.runCtl(stdout, "enable", state.UnitName); err != nil {
			rollback.failed = true
			return err
		}
	}
	if !opt.NoStart {
		if err := ops.runCtl(stdout, "start", state.UnitName); err != nil {
			rollback.failed = true
			return err
		}
	}

	_, _ = fmt.Fprintln(stdout, "[INFO] Install completed.")
	_, _ = fmt.Fprintf(stdout, "[INFO] Binary: %s\n[INFO] Config: %s\n[INFO] Unit:   %s\n",
		state.BinaryPath, state.ConfigPath, unitPath)
	_, _ = fmt.Fprintf(stdout, "[INFO] Run as: %s\n", state.User)
	return nil
}

// Uninstall stops/disables the service and removes installed files.
func Uninstall(opt Options, stdout io.Writer, purge bool) error {
	return uninstallWith(defaultOps(), opt, stdout, purge)
}

func uninstallWith(ops *sysOps, opt Options, stdout io.Writer, purge bool) error {
	if err := checkRoot(ops); err != nil {
		return err
	}
	state, err := readStateAt(ops.statePath())
	if err != nil {
		return err
	}
	if opt.User != "" && state.User != opt.User {
		return fmt.Errorf("installed user is %q, got -u %q; refusing", state.User, opt.User)
	}
	unitPath := ops.unitPath(state.UnitName)

	_ = ops.runCtl(stdout, "stop", state.UnitName)
	_ = ops.runCtl(stdout, "disable", state.UnitName)
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove unit: %w", err)
	}
	if err := ops.runCtl(stdout, "daemon-reload"); err != nil {
		return err
	}
	_ = os.Remove(ops.statePath())

	if purge {
		for _, p := range []string{state.BinaryPath, state.ConfigPath} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				_, _ = fmt.Fprintf(stdout, "[WARN] remove %s: %v\n", p, err)
			}
		}
		for _, dir := range []string{state.LogDir, state.WorkDir} {
			if dir != "" {
				if err := os.RemoveAll(dir); err != nil {
					_, _ = fmt.Fprintf(stdout, "[WARN] remove dir %s: %v\n", dir, err)
				}
			}
		}
		_, _ = fmt.Fprintln(stdout, "[INFO] Purged config, logs and state.")
	} else {
		_, _ = fmt.Fprintln(stdout, "[INFO] Config, logs and state kept. Use --purge to remove.")
	}
	_, _ = fmt.Fprintln(stdout, "[INFO] Uninstall completed.")
	return nil
}

// newConfigData returns the config to install: the source passed via --config
// when available, otherwise the commented default template.
func newConfigData(cfg *config.Config, opt Options) ([]byte, error) {
	if opt.ConfigPath != "" && opt.ConfigPath != cfg.Service.ConfigPath {
		if _, err := os.Stat(opt.ConfigPath); err == nil {
			return os.ReadFile(opt.ConfigPath)
		}
	}
	var buf strings.Builder
	if err := config.WriteTemplate(&buf); err != nil {
		return nil, err
	}
	return []byte(buf.String()), nil
}

func readStateAt(path string) (*InstallState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read install state: %w (is gslb installed?)", err)
	}
	var s InstallState
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("parse install state: %w", err)
	}
	return &s, nil
}

func chownTo(path, user, group string, mode os.FileMode) error {
	owner := user
	if group != "" {
		owner = user + ":" + group
	}
	if out, err := exec.Command("chown", owner, path).CombinedOutput(); err != nil {
		return fmt.Errorf("chown %s: %w (%s)", path, err, strings.TrimSpace(string(out)))
	}
	return os.Chmod(path, mode)
}

func sameFile(a, b string) bool {
	ai, e1 := os.Stat(a)
	bi, e2 := os.Stat(b)
	return e1 == nil && e2 == nil && os.SameFile(ai, bi)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func (s *sysOps) runCtl(w io.Writer, args ...string) error {
	out, err := s.ctl(args...)
	if len(out) > 0 {
		_, _ = fmt.Fprintf(w, "[systemctl] %s\n", strings.TrimSpace(string(out)))
	}
	if err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

type rollbackPlan struct {
	failed  bool
	actions []func()
}

func (r *rollbackPlan) addRestore(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		r.addRemove(path)
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	mode := info.Mode()
	r.actions = append(r.actions, func() { _ = os.WriteFile(path, data, mode) })
}

func (r *rollbackPlan) addRemove(path string) {
	r.actions = append(r.actions, func() { _ = os.Remove(path) })
}

func (r *rollbackPlan) run(ops *sysOps, w io.Writer) {
	_, _ = fmt.Fprintln(w, "[ERROR] Install failed; rolling back...")
	for i := len(r.actions) - 1; i >= 0; i-- {
		r.actions[i]()
	}
	_, _ = ops.ctl("daemon-reload")
}
