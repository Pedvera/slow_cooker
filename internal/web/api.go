package web

import (
	"crypto/subtle"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/tarpit"
)

type agentView struct {
	Object string `json:"object"`
	agents.Agent
	Trapped bool `json:"trapped"`
}

type eventView struct {
	Object string `json:"object"`
	agents.Event
}

func viewAgent(a agents.Agent) agentView {
	return agentView{"agent", a, time.Now().Before(a.TrappedUntil)}
}

// Control serves the decide endpoint and the API. It must not be reachable from the internet.
func Control(g *Guard, pit *tarpit.Pit, token string, extra map[string]http.Handler) http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		list(w, r, g.Tracker.Agents(), func(a agents.Agent) string { return a.ID }, func(a agents.Agent) any { return viewAgent(a) })
	})
	api.HandleFunc("GET /api/v1/agents/{id}", func(w http.ResponseWriter, r *http.Request) {
		a, ok := g.Tracker.Agent(r.PathValue("id"))
		if !ok {
			fail(w, http.StatusNotFound, "no such agent")
			return
		}
		writeJSON(w, http.StatusOK, viewAgent(a))
	})
	api.HandleFunc("POST /api/v1/agents/{id}/release", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := g.Tracker.Agent(r.PathValue("id")); !ok {
			fail(w, http.StatusNotFound, "no such agent")
			return
		}
		a := g.Tracker.Update(r.PathValue("id"), func(a *agents.Agent) { a.TrappedUntil = time.Now() })
		writeJSON(w, http.StatusOK, viewAgent(a))
	})
	api.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		list(w, r, g.Tracker.Events(r.URL.Query().Get("agent")), func(e agents.Event) string { return e.ID }, func(e agents.Event) any { return eventView{"event", e} })
	})
	api.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, struct {
			Object string `json:"object"`
			agents.Stats
			Held int64 `json:"held_connections"`
		}{"stats", g.Tracker.Stats(), pit.Held()})
	})
	for route, h := range extra {
		api.Handle(route, h)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/decide", g.Decide)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		api.ServeHTTP(w, r)
	})
	return mux
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message}})
}

// list pages the way Stripe does: limit plus starting_after.
func list[T any](w http.ResponseWriter, r *http.Request, items []T, id func(T) string, view func(T) any) {
	limit := 20
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 100 {
			fail(w, http.StatusBadRequest, "limit must be between 1 and 100")
			return
		}
		limit = n
	}
	if after := r.URL.Query().Get("starting_after"); after != "" {
		i := slices.IndexFunc(items, func(v T) bool { return id(v) == after })
		if i < 0 {
			fail(w, http.StatusBadRequest, "starting_after does not exist")
			return
		}
		items = items[i+1:]
	}
	more := len(items) > limit
	data := []any{}
	for _, v := range items[:min(limit, len(items))] {
		data = append(data, view(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data, "has_more": more})
}
