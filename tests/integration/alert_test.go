package integration

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/alert"
)

func TestAlerts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		target     alert.Target
		path, want string
	}{
		{alert.Target{Type: "slack"}, "/", `\u0026lt;!channel\u0026gt;`},
		{alert.Target{Type: "telegram", Token: "T", Chat: "42"}, "/botT/sendMessage", `"chat_id":"42"`},
		{alert.Target{Type: "discord"}, "/", `"allowed_mentions":{"parse":[]}`},
		{alert.Target{Type: "webhook"}, "/", `"kind":"trapped"`},
	} {
		t.Run(c.target.Type, func(t *testing.T) {
			t.Parallel()
			got := make(chan string, 10)
			tries := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tries++; tries == 1 {
					w.WriteHeader(500)
					return
				}
				body, _ := io.ReadAll(r.Body)
				got <- r.URL.Path + " " + string(body)
			}))
			defer srv.Close()
			c.target.URL = srv.URL
			s := alert.Start(t.Context(), []alert.Target{c.target}, time.Millisecond)
			s.Notify(agents.Event{Kind: agents.Request, Client: "ignored"})
			s.Notify(agents.Event{Kind: agents.Trapped, Client: "<!channel>", IP: "6.6.6.6"})
			select {
			case msg := <-got:
				if !strings.HasPrefix(msg, c.path+" ") || !strings.Contains(msg, c.want) || strings.Contains(msg, "ignored") {
					t.Errorf("got %s", msg)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no alert after a retry")
			}
		})
	}
}
