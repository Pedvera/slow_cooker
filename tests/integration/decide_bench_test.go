package integration

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/internal/web"
)

// BenchmarkDecide measures what a normal visitor pays, without the network.
// The flood case adds new attackers all the time with the tracker full, and reads the API.
func BenchmarkDecide(b *testing.B) {
	for _, flood := range []bool{false, true} {
		b.Run(fmt.Sprintf("flood=%v", flood), func(b *testing.B) {
			set, err := rules.Compile(nil, rules.SafeGroups, rules.Allow{})
			if err != nil {
				b.Fatal(err)
			}
			tr, err := agents.New(secret, agents.Memory{}, canaries)
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			g := &web.Guard{Rules: set, Tracker: tr, Sticky: time.Minute}
			stop, done := make(chan struct{}), make(chan struct{})
			if flood {
				for i := range 50_000 {
					tr.Trap("6.6.6.6", fmt.Sprint("old", i), time.Minute, "env", "GET /.env")
				}
				go func() {
					defer close(done)
					for i := 0; ; i++ {
						select {
						case <-stop:
							return
						default:
						}
						tr.Trap("6.6.6.6", fmt.Sprint("new", i), time.Minute, "env", "GET /.env")
						if i%500 == 0 {
							tr.Events("")
							tr.Agents()
						}
						if i%10 == 0 {
							time.Sleep(time.Millisecond)
						}
					}
				}()
			} else {
				close(done)
			}
			req := httptest.NewRequest(http.MethodGet, "/decide", nil)
			req.Header.Set("X-Forwarded-Uri", "/products/42?ref=home")
			req.Header.Set("X-Forwarded-Method", "GET")
			req.Header.Set("Authorization", "Bearer real-user-token")
			req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
			var all []time.Duration
			for b.Loop() {
				w := httptest.NewRecorder()
				t := time.Now()
				g.Decide(w, req)
				all = append(all, time.Since(t))
				if w.Code != http.StatusNoContent {
					b.Fatal(w.Code)
				}
			}
			close(stop)
			<-done
			slices.Sort(all)
			b.ReportMetric(float64(all[len(all)*999/1000].Nanoseconds()), "p99.9-ns")
			b.ReportMetric(float64(all[len(all)-1].Microseconds()), "max-us")
		})
	}
}
