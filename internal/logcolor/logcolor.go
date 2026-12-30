// Package logcolor colors log lines for a terminal.
package logcolor

import (
	"io"
	"regexp"
)

const reset = "\x1b[0m"

var (
	line   = regexp.MustCompile(`(?s)^(\S+ \S+) (DEBUG|INFO|WARN|ERROR) (.*?)( \w+=.*)?\n$`)
	key    = regexp.MustCompile(` (\w+=)`)
	levels = map[string]string{"DEBUG": "\x1b[2m", "INFO": "\x1b[32m", "WARN": "\x1b[33m", "ERROR": "\x1b[31m"}
	events = map[string]string{
		"trapped": "\x1b[1;33m", "canary_reused": "\x1b[1;31m", "ssh_login": "\x1b[1;35m", "ssh_command": "\x1b[35m",
		"request": "\x1b[36m", "request done": "\x1b[34m", "alert sent": "\x1b[2m",
	}
)

// Writer colors each line that the log package writes to it.
type Writer struct{ Out io.Writer }

func (w Writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.Out, Line(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Line returns s unchanged if it is not a log line.
func Line(s string) string {
	m := line.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	msg := m[3]
	if c := events[msg]; c != "" {
		msg = c + msg + reset
	}
	return "\x1b[2m" + m[1] + reset + " " + levels[m[2]] + m[2] + reset + " " + msg + key.ReplaceAllString(m[4], " \x1b[2m$1"+reset) + "\n"
}
