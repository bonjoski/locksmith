package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/bonjoski/kit/logging"
)

func parseDaemonLogConfig(formatRaw, levelRaw string) (string, slog.Level, error) {
	var fmtVal string
	switch strings.ToLower(strings.TrimSpace(formatRaw)) {
	case "json":
		fmtVal = "json"
	case "text":
		fmtVal = "text"
	default:
		return "", slog.LevelInfo, fmt.Errorf("invalid --log-format %q (must be json or text)", formatRaw)
	}
	var lvlVal slog.Level
	switch strings.ToLower(strings.TrimSpace(levelRaw)) {
	case "debug":
		lvlVal = slog.LevelDebug
	case "info":
		lvlVal = slog.LevelInfo
	case "warn":
		lvlVal = slog.LevelWarn
	case "error":
		lvlVal = slog.LevelError
	default:
		return "", slog.LevelInfo, fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", levelRaw)
	}
	return fmtVal, lvlVal, nil
}

func configureStderrLogger(formatRaw, levelRaw string, w io.Writer) error {
	fmtVal, lvlVal, err := parseDaemonLogConfig(formatRaw, levelRaw)
	if err != nil {
		return err
	}
	if w == nil {
		w = os.Stderr
	}
	slog.SetDefault(logging.NewLogger(logging.Config{
		Format: fmtVal,
		Level:  lvlVal,
		Writer: w,
	}))
	return nil
}

func configureStdioMCPLogger(formatRaw, levelRaw string) error {
	fmtVal, lvlVal, err := parseDaemonLogConfig(formatRaw, levelRaw)
	if err != nil {
		return err
	}
	if fmtVal == "text" {
		slog.SetDefault(logging.NewLogger(logging.Config{
			Format: "text",
			Level:  lvlVal,
			Writer: os.Stderr,
		}))
		return nil
	}
	slog.SetDefault(logging.NewStdioMCPLogger(lvlVal))
	return nil
}
