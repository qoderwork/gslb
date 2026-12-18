// Package logx builds the shared structured logger.
//
// Records go to a rotating file sink (lumberjack, same shape as ismad) by
// default; console/stderr mirroring (journald) is opt-in via log.console.
package logx

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/natefinch/lumberjack.v2"

	"gslb/internal/config"
)

// New builds the logger from cfg.Log and returns a close function for the
// file sink. It refuses to create a logger with no sink at all.
func New(cfg *config.Config) (*slog.Logger, func() error, error) {
	lc := cfg.Log
	var level slog.Level
	switch strings.ToLower(lc.Level) {
	case "", "info":
		level = slog.LevelInfo
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return nil, nil, fmt.Errorf("logx: invalid log level %q", lc.Level)
	}

	var writers []io.Writer
	var lj *lumberjack.Logger
	if lc.File.Path != "" {
		if err := os.MkdirAll(filepath.Dir(lc.File.Path), 0o750); err != nil {
			return nil, nil, fmt.Errorf("logx: create log dir: %w", err)
		}
		lj = &lumberjack.Logger{
			Filename:   lc.File.Path,
			MaxSize:    lc.File.MaxSizeMB,
			MaxBackups: lc.File.MaxBackups,
			MaxAge:     lc.File.MaxAgeDays,
			Compress:   lc.File.Compress,
			LocalTime:  true,
		}
		writers = append(writers, lj)
	}
	if lc.Console {
		writers = append(writers, os.Stderr)
	}
	if len(writers) == 0 {
		return nil, nil, errors.New("logx: no log sink: log.console is false and log.file.path is empty")
	}
	w := io.Writer(writers[0])
	if len(writers) > 1 {
		w = io.MultiWriter(writers...)
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	switch strings.ToLower(lc.Format) {
	case "console", "text":
		h = slog.NewTextHandler(w, opts)
	default:
		h = slog.NewJSONHandler(w, opts)
	}
	closer := func() error {
		if lj != nil {
			return lj.Close()
		}
		return nil
	}
	return slog.New(h), closer, nil
}
