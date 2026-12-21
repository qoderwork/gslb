package svc

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gslb/internal/config"
)

// fakeOps wires Install/Uninstall to a temp directory and a fake systemctl,
// so the host-mutating code path is exercised without touching /etc.
type fakeOps struct {
	ops        *sysOps
	calls      []string
	dir        string
	ctlFailOn  string // fail systemctl when args contain this token
	createdUsr []string
}

func newFakeOps(t *testing.T) *fakeOps {
	t.Helper()
	dir := t.TempDir()
	f := &fakeOps{dir: dir}
	f.ops = &sysOps{
		geteuid:          func() int { return 0 },
		systemdAvailable: func() bool { return true },
		stateFile:        filepath.Join(dir, "etc", "gslb", "installed.json"),
		unitDir:          filepath.Join(dir, "etc", "systemd", "system"),
		userExists:       func(string) bool { return true },
		createUser: func(u string) error {
			f.createdUsr = append(f.createdUsr, u)
			return nil
		},
		systemctl: func(args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			f.calls = append(f.calls, joined)
			if f.ctlFailOn != "" && strings.Contains(joined, f.ctlFailOn) {
				return []byte("boom"), os.ErrInvalid
			}
			return []byte("ok"), nil
		},
	}
	return f
}

// installCfg returns a test config with all paths redirected under dir.
func (f *fakeOps) installCfg() *config.Config {
	cfg := config.Default()
	cfg.Service.User = "gslb"
	cfg.Service.BinaryPath = filepath.Join(f.dir, "usr", "local", "bin", "gslb")
	cfg.Service.ConfigPath = filepath.Join(f.dir, "etc", "gslb", "gslb.yaml")
	cfg.Service.WorkDir = filepath.Join(f.dir, "var", "lib", "gslb")
	cfg.Service.LogDir = filepath.Join(f.dir, "var", "log", "gslb")
	cfg.Service.UnitName = "gslb.service"
	cfg.Site = "A"
	cfg.NodeIP = "192.168.1.88"
	// chown runs `chown` (root on Linux CI); on Windows the chown binary
	// does not exist, so those steps are WARN-only by design and do not fail.
	return cfg
}

func writeSrcBinary(t *testing.T, dir string) string {
	t.Helper()
	base := filepath.Join(dir, "dist")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(base, "gslb")
	if err := os.WriteFile(src, []byte("#!fake gslb\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return base
}

func TestInstallAndUninstallHappyPath(t *testing.T) {
	f := newFakeOps(t)
	cfg := f.installCfg()
	srcDir := writeSrcBinary(t, f.dir)
	var out bytes.Buffer
	if err := installWith(f.ops, cfg, Options{BaseDir: srcDir}, &out); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	// Files landed.
	for _, p := range []string{cfg.Service.BinaryPath, cfg.Service.ConfigPath, f.ops.statePath(),
		f.ops.unitPath(cfg.Service.UnitName)} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	// systemctl order: daemon-reload, enable, start.
	got := strings.Join(f.calls, ",")
	if !strings.Contains(got, "daemon-reload") || !strings.Contains(got, "enable gslb.service") ||
		!strings.Contains(got, "start gslb.service") {
		t.Errorf("systemctl calls = %v", f.calls)
	}
	// A second install keeps the existing config and stages .new only.
	cfg2 := cfg
	cfg2.Site = "B"
	out.Reset()
	if err := installWith(f.ops, cfg2, Options{BaseDir: srcDir}, &out); err != nil {
		t.Fatalf("second install: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(cfg.Service.ConfigPath + ".new"); err != nil {
		t.Errorf("expected staged .new config: %v", err)
	}
	installed, _ := os.ReadFile(cfg.Service.ConfigPath)
	// The first install (no source config file) writes the template; the
	// second install with a different site must NOT overwrite it.
	if !strings.Contains(string(installed), "site:") {
		t.Errorf("installed config missing site line:\n%s", installed)
	}
	if strings.Contains(string(installed), "site: B") {
		t.Errorf("second install must not overwrite the installed config:\n%s", installed)
	}

	// Uninstall without purge keeps config/logs.
	out.Reset()
	if err := uninstallWith(f.ops, Options{}, &out, false); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if _, err := os.Stat(f.ops.unitPath(cfg.Service.UnitName)); !os.IsNotExist(err) {
		t.Errorf("unit should be removed, stat err=%v", err)
	}
	if _, err := os.Stat(cfg.Service.ConfigPath); err != nil {
		t.Errorf("config must be kept without --purge: %v", err)
	}
	// systemctl stop/disable/reload were called.
	got = strings.Join(f.calls, ",")
	if !strings.Contains(got, "stop gslb.service") || !strings.Contains(got, "disable gslb.service") {
		t.Errorf("systemctl calls = %v", f.calls)
	}
}

func TestInstallRollsBackOnSystemctlFailure(t *testing.T) {
	f := newFakeOps(t)
	f.ctlFailOn = "start"
	cfg := f.installCfg()
	srcDir := writeSrcBinary(t, f.dir)
	var out bytes.Buffer
	if err := installWith(f.ops, cfg, Options{BaseDir: srcDir}, &out); err == nil {
		t.Fatal("install should fail when systemctl start fails")
	}
	if !strings.Contains(out.String(), "rolling back") {
		t.Errorf("missing rollback notice:/n%s", out.String())
	}
	// Everything install created must be gone again.
	for _, p := range []string{cfg.Service.BinaryPath, cfg.Service.ConfigPath, f.ops.statePath(),
		f.ops.unitPath(cfg.Service.UnitName)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be rolled back, stat err=%v", p, err)
		}
	}
}

func TestInstallRequiresRoot(t *testing.T) {
	f := newFakeOps(t)
	f.ops.geteuid = func() int { return 1000 }
	var out bytes.Buffer
	err := installWith(f.ops, f.installCfg(), Options{}, &out)
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("non-root install must fail, got %v", err)
	}
}

func TestInstallCreatesUserWhenAsked(t *testing.T) {
	f := newFakeOps(t)
	f.ops.userExists = func(string) bool { return false }
	cfg := f.installCfg()
	srcDir := writeSrcBinary(t, f.dir)
	var out bytes.Buffer
	if err := installWith(f.ops, cfg, Options{BaseDir: srcDir}, &out); err == nil ||
		!strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing user without --create-user must fail, got %v", err)
	}
	out.Reset()
	if err := installWith(f.ops, cfg, Options{BaseDir: srcDir, CreateUser: true}, &out); err != nil {
		t.Fatalf("install with create-user: %v\n%s", err, out.String())
	}
	if len(f.createdUsr) != 1 || f.createdUsr[0] != "gslb" {
		t.Errorf("created users = %v", f.createdUsr)
	}
}

func TestUninstallPurgeRemovesConfig(t *testing.T) {
	f := newFakeOps(t)
	cfg := f.installCfg()
	srcDir := writeSrcBinary(t, f.dir)
	var out bytes.Buffer
	if err := installWith(f.ops, cfg, Options{BaseDir: srcDir, NoStart: true, NoEnable: true}, &out); err != nil {
		t.Fatalf("install: %v", err)
	}
	out.Reset()
	if err := uninstallWith(f.ops, Options{}, &out, true); err != nil {
		t.Fatalf("uninstall purge: %v", err)
	}
	for _, p := range []string{cfg.Service.ConfigPath, cfg.Service.BinaryPath, f.ops.statePath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be purged, stat err=%v", p, err)
		}
	}
}

func TestUninstallRejectsWrongUser(t *testing.T) {
	f := newFakeOps(t)
	cfg := f.installCfg()
	srcDir := writeSrcBinary(t, f.dir)
	var out bytes.Buffer
	if err := installWith(f.ops, cfg, Options{BaseDir: srcDir, NoStart: true, NoEnable: true}, &out); err != nil {
		t.Fatalf("install: %v", err)
	}
	err := uninstallWith(f.ops, Options{User: "someoneelse"}, &out, false)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("wrong -u must be refused, got %v", err)
	}
}
