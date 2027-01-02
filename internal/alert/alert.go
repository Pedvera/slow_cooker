// Package alert tells people that somebody is in the trap.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/metrics"
)

type Target struct {
	Type   string   `toml:"type"`
	URL    string   `toml:"url"`
	Token  string   `toml:"token"`
	Chat   string   `toml:"chat"`
	Events []string `toml:"events"`
}

var defaultEvents = []string{agents.Trapped, agents.Canary, agents.SSHLogin}

func (t Target) Validate() error {
	switch t.Type {
	case "slack", "webhook":
		if t.URL == "" {
			return fmt.Errorf("%s alert needs url", t.Type)
		}
	case "telegram":
		if t.Token == "" || t.Chat == "" {
			return errors.New("telegram alert needs token and chat")
		}
	case "discord":
		if t.URL == "" {
			return errors.New("discord alert needs url")
		}
	default:
		return fmt.Errorf("unknown alert type %q, use slack, telegram, discord or webhook", t.Type)
	}
	known := []string{agents.Observed, agents.Trapped, agents.Request, agents.Login, agents.Canary, agents.SSHLogin, agents.SSHCommand}
	for _, e := range t.Events {
		if !slices.Contains(known, e) {
			return fmt.Errorf("unknown alert event %q", e)
		}
	}
	return nil
}

type Sender struct {
	targets []*queue
	client  *http.Client
	pause   time.Duration
}

type queue struct {
	Target
	events  chan agents.Event
	skipped atomic.Int64
}

// Start runs one worker per target. pause is the shortest gap between two messages.
func Start(ctx context.Context, targets []Target, pause time.Duration) *Sender {
	s := &Sender{client: &http.Client{Timeout: 10 * time.Second}, pause: pause}
	for _, t := range targets {
		if len(t.Events) == 0 {
			t.Events = defaultEvents
		}
		q := &queue{Target: t, events: make(chan agents.Event, 100)}
		s.targets = append(s.targets, q)
		go s.work(ctx, q)
	}
	return s
}

// Notify never blocks: when a target falls behind, events are counted and dropped.
func (s *Sender) Notify(e agents.Event) {
	for _, q := range s.targets {
		if !slices.Contains(q.Events, e.Kind) {
			continue
		}
		select {
		case q.events <- e:
		default:
			q.skipped.Add(1)
		}
	}
}

func (s *Sender) work(ctx context.Context, q *queue) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-q.events:
			skipped := q.skipped.Swap(0)
			metrics.Add("alert_skipped", skipped)
			if err := s.deliver(ctx, q.Target, e, skipped); err != nil {
				metrics.Add("alert_failed", 1)
				slog.Error("alert failed", "type", q.Type, "event", e.Kind, "agent", e.Agent, "ip", e.IP, "err", err)
			} else {
				slog.Info("alert sent", "type", q.Type, "event", e.Kind, "agent", e.Agent, "ip", e.IP, "skipped", skipped)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.pause):
		}
	}
}

func (s *Sender) deliver(ctx context.Context, t Target, e agents.Event, skipped int64) error {
	target, payload := message(t, e, skipped)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	for attempt := range 3 {
		if err = s.post(ctx, target, body); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.pause << attempt):
		}
	}
	return err
}

func (s *Sender) post(ctx context.Context, target string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("alert url is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		// url.Error prints the address, and Slack and Telegram addresses contain the secret.
		if inner, ok := errors.AsType[*url.Error](err); ok {
			return inner.Err
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func message(t Target, e agents.Event, skipped int64) (string, any) {
	if t.Type == "webhook" {
		return t.URL, map[string]any{"object": "event", "data": e, "skipped": skipped}
	}
	title := map[string]string{
		agents.Trapped:  "New attacker in the trap",
		agents.Canary:   "A leaked fake secret was reused",
		agents.SSHLogin: "Attacker logged in to the fake SSH",
	}[e.Kind]
	if title == "" {
		title = e.Kind
	}
	text := fmt.Sprintf("slow_cooker: %s\nIP: %s\nClient: %s\nAgent: %s", title, e.IP, e.Client, e.Agent)
	if e.Detail != "" {
		text += "\nDetail: " + e.Detail
	}
	if skipped > 0 {
		text += fmt.Sprintf("\n%d earlier alerts were skipped", skipped)
	}
	if t.Type == "discord" {
		// The attacker controls parts of the text, so mentions must stay disabled.
		return t.URL, map[string]any{
			"content":          text,
			"allowed_mentions": map[string]any{"parse": []string{}},
		}
	}
	if t.Type == "telegram" {
		base := t.URL
		if base == "" {
			base = "https://api.telegram.org"
		}
		return base + "/bot" + t.Token + "/sendMessage", map[string]any{"chat_id": t.Chat, "text": text}
	}
	// The attacker controls parts of the text, so <!channel> must not work.
	return t.URL, map[string]any{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)}
}
