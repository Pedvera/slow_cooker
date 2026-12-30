package unit

import (
	"bytes"
	"log"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"github.com/msoedov/slow_cooker/internal/logcolor"
)

func TestLogColor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"event", "d t INFO trapped rule=env\n", "\x1b[2md t\x1b[0m \x1b[32mINFO\x1b[0m \x1b[1;33mtrapped\x1b[0m \x1b[2mrule=\x1b[0menv\n"},
		{"two words", "d t INFO request done held=8s\n", "\x1b[2md t\x1b[0m \x1b[32mINFO\x1b[0m \x1b[34mrequest done\x1b[0m \x1b[2mheld=\x1b[0m8s\n"},
		{"no values", "d t WARN trap is full\n", "\x1b[2md t\x1b[0m \x1b[33mWARN\x1b[0m trap is full\n"},
		{"not a log line", "panic: boom\n", "panic: boom\n"},
	} {
		if got := logcolor.Line(tc.in); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// An attacker must not be able to send terminal codes through the log.
func TestLogKeepsAttackerCodesEscaped(t *testing.T) {
	var out bytes.Buffer
	before := log.Writer()
	log.SetOutput(logcolor.Writer{Out: &out})
	defer log.SetOutput(before)
	slog.Info("request", "client", "evil\x1b[2J\x1b]0;x\a", "detail", "GET /\nfake line")
	plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(out.String(), "")
	if strings.ContainsAny(plain, "\x1b\a") || strings.Count(plain, "\n") != 1 || !strings.Contains(plain, `client="evil\x1b[2J`) {
		t.Errorf("got %q", plain)
	}
}
