package integration

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/msoedov/slow_cooker/internal/agents"
)

func TestStoresSurviveRestart(t *testing.T) {
	t.Parallel()
	mini := miniredis.RunT(t)
	dir := t.TempDir()
	stores := map[string]func() (agents.Store, error){
		"file":  func() (agents.Store, error) { return agents.File{Dir: dir}, nil },
		"redis": func() (agents.Store, error) { return agents.NewRedis("redis://" + mini.Addr()) },
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store, err := open()
			if err != nil {
				t.Fatal(err)
			}
			tr := tracker(t, store)
			id := tr.Trap("6.6.6.6", "bot", time.Hour, "env", "GET /.env").ID
			tr.Hit(id)
			tr.Waste(id, 3*time.Second)
			if err := tr.Close(); err != nil {
				t.Fatal(err)
			}
			if store, err = open(); err != nil {
				t.Fatal(err)
			}
			tr = tracker(t, store)
			defer tr.Close()
			if got := tr.Stats(); !tr.Trapped("6.6.6.6", "bot") || got.Agents != 1 || got.Hits != 1 || got.WastedMS != 3000 || len(tr.Events(id)) != 1 {
				t.Errorf("after restart: %+v, %d events", got, len(tr.Events(id)))
			}
			if !tr.IsCanary(world(id).DBPassword) {
				t.Error("leaked secrets are forgotten")
			}
		})
	}
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	if _, err := agents.NewRedis("nope"); err == nil {
		t.Error("bad url: want an error")
	}
	down, err := agents.NewRedis("redis://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agents.New(secret, down, canaries); err == nil {
		t.Error("redis is down: want an error at start")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agents.jsonl"), []byte(`{"id":"agt_a","last_seen":"2999-01-01T00:00:00Z"}`+"\n"+`{"id":"agt_b","la`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := (agents.File{Dir: dir}).Load(); err != nil || len(got) != 1 {
		t.Errorf("cut line: %v, %v", got, err)
	}
}

func TestRedisSyncsAgentsAcrossInstances(t *testing.T) {
	t.Parallel()
	mini := miniredis.RunT(t)
	open := func() *agents.Tracker {
		store, err := agents.NewRedis("redis://" + mini.Addr())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := agents.New(secret, store, canaries)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	a, b := open(), open()
	defer a.Close()
	defer b.Close()
	id := a.Trap("8.8.4.4", "remote-bot", time.Hour, "env", "GET /.env").ID
	deadline := time.Now().Add(6 * time.Second)
	for !b.Trapped("8.8.4.4", "remote-bot") {
		if time.Now().After(deadline) {
			t.Fatal("second instance never learned the trapped client")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := b.Agent(id); !ok {
		t.Errorf("remote agent %s is missing", id)
	}
	if !b.IsCanary(world(id).DBPassword) {
		t.Error("second instance does not know the remote canary")
	}
}
