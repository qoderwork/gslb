// Package logx builds the shared structured logger.
package logx

import (
	"io"
	"log/slog"

	"gslb/internal/config"
)

// New returns a JSON slog logger writing to w (journald captures stderr).
func New(cfg *config.Config, w io.Writer) *slog.Logger {
	level := slog.LevelInfo
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}
