package monitoring

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// SystemLogEntry captures a single Master API system log line in memory.
type SystemLogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// SystemLogBuffer implements io.Writer to keep an in-memory rolling log buffer for the 4-tab Logs viewer.
type SystemLogBuffer struct {
	mu      sync.RWMutex
	maxSize int
	entries []SystemLogEntry
}

func NewSystemLogBuffer(maxSize int) *SystemLogBuffer {
	if maxSize <= 0 {
		maxSize = 1000
	}
	return &SystemLogBuffer{maxSize: maxSize}
}

func (b *SystemLogBuffer) Write(p []byte) (int, error) {
	lines := strings.Split(strings.TrimRight(string(p), "\r\n"), "\n")
	now := time.Now().UTC().Format(time.RFC3339)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lvl := classifyLogLevel(line)
		b.entries = append(b.entries, SystemLogEntry{
			Timestamp: now,
			Level:     lvl,
			Message:   line,
		})
	}
	if len(b.entries) > b.maxSize {
		b.entries = b.entries[len(b.entries)-b.maxSize:]
	}
	return len(p), nil
}

func (b *SystemLogBuffer) Add(level, msg string) {
	_, _ = b.Write([]byte(fmt.Sprintf("[%s] %s\n", strings.ToUpper(level), msg)))
}

func (b *SystemLogBuffer) List(level string, limit int) []SystemLogEntry {
	lvlFilter := strings.ToUpper(strings.TrimSpace(level))
	if limit <= 0 {
		limit = 200
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]SystemLogEntry, 0, limit)
	for i := len(b.entries) - 1; i >= 0 && len(out) < limit; i-- {
		e := b.entries[i]
		if lvlFilter != "" && lvlFilter != "ALL" && e.Level != lvlFilter {
			continue
		}
		out = append(out, e)
	}
	return out
}

func classifyLogLevel(line string) string {
	upper := strings.ToUpper(line)
	if strings.Contains(upper, "ERROR") || strings.Contains(upper, "FATAL") || strings.Contains(upper, "FAIL") {
		return "ERROR"
	}
	if strings.Contains(upper, "WARN") {
		return "WARN"
	}
	return "INFO"
}
