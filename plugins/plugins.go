// Package plugins lets optional features plug in without the core knowing about them.
// A plugin registers itself in init and is enabled by a [plugin.<name>] table in the config.
package plugins

import (
	"fmt"
	"net/http"

	"github.com/msoedov/slow_cooker/internal/agents"
)

type Host struct {
	Options map[string]any
	Stats   func() agents.Stats
	Held    func() int64 // connections held right now
}

// Plugin may leave any field empty. Handler is served on the control address.
type Plugin struct {
	OnEvent func(agents.Event)
	Route   string
	Handler http.Handler
}

var registry = map[string]func(Host) (Plugin, error){}

func Register(name string, start func(Host) (Plugin, error)) { registry[name] = start }

func Known(name string) bool { return registry[name] != nil }

func Start(name string, h Host) (Plugin, error) {
	start := registry[name]
	if start == nil {
		return Plugin{}, fmt.Errorf("unknown plugin %q", name)
	}
	return start(h)
}
