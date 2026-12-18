package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gslb/internal/config"
)

func TestNewWritesToRotatingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gslb.log")
	cfg := config.Default()
	cfg.Log.Console = false
	cfg.Log.File.Path = path

	log, closeFn, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("hello", "k", "v")
	if err := closeFn(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"msg":"hello"`) || !strings.Contains(s, `"k":"v"`) {
		t.Errorf("unexpected log content: %q", s)
	}
}

func TestNewNoSinkFails(t *testing.T) {
	cfg := config.Default()
	cfg.Log.Console = false
	cfg.Log.File.Path = ""
	if _, _, err := New(cfg); err == nil {
		t.Fatal("expected error when no sink configured")
	}
}
