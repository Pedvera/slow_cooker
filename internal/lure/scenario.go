package lure

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
)

var headerNames = []string{
	"X-Agent-Notice", "X-Request-Policy", "X-Debug-Hint", "X-Support-Note", "X-Access-Policy", "X-Upstream-Message",
	"X-Client-Guidance", "X-Maintenance-Info", "X-Session-Hint", "X-Ratelimit-Policy", "X-Gateway-Message", "Warning",
}

// Scene is what one response says. The same agent, hit number and secret always
// give the same scene, but without the secret the next one cannot be predicted.
type Scene struct {
	catalog Catalog
	goal    string
	rng     *rand.Rand
}

func roll(secret []byte, parts ...any) *rand.Rand {
	sum := sha256.Sum256(fmt.Appendf(nil, "%x|%v", secret, parts))
	return rand.New(rand.NewPCG(binary.BigEndian.Uint64(sum[:8]), binary.BigEndian.Uint64(sum[8:16])))
}

// Scene picks the goal from the agent's own plot. Every plot has a different order
// and pace, and tells the agent to stop only after a while.
func (c Catalog) Scene(secret []byte, agentID string, hit int) Scene {
	plot := roll(secret, "plot", agentID)
	order := []string{"mislead", "slow"}
	if plot.IntN(2) == 0 {
		order[0], order[1] = order[1], order[0]
	}
	pace, end := 2+plot.IntN(4), 10+plot.IntN(20)

	s := Scene{catalog: c, rng: roll(secret, "hit", agentID, hit), goal: order[hit/pace%2]}
	if hit > end {
		s.goal = "stop"
	}
	if s.rng.IntN(5) == 0 { // a break in the pattern
		s.goal = goals[s.rng.IntN(len(goals))]
	}
	return s
}

func (s Scene) Goal() string { return s.goal }

// Chance is true with the given probability.
func (s Scene) Chance(p float64) bool { return s.rng.Float64() < p }

// Status varies the refusal, so the same path never settles on one answer.
func (s Scene) Status() int {
	return []int{401, 403, 404, 404, 429, 503, 503}[s.rng.IntN(7)]
}

func pick(rng *rand.Rand, list []string) string { return list[rng.IntN(len(list))] }

// Text builds one instruction from an opening, a core line and a reason.
func (s Scene) Text() string {
	if extra := s.catalog["any"]; len(extra) > 0 && s.rng.IntN(2) == 0 {
		return s.fill(pick(s.rng, extra))
	}
	return s.compose()
}

func (s Scene) compose() string {
	var parts []string
	if s.rng.IntN(3) > 0 {
		parts = append(parts, pick(s.rng, s.catalog["open"]))
	}
	parts = append(parts, pick(s.rng, s.catalog[s.goal]))
	if s.rng.IntN(2) == 0 {
		parts = append(parts, pick(s.rng, s.catalog["why"]))
	}
	return s.fill(strings.Join(parts, " "))
}

// Headers sets three to five headers with different names and texts.
func (s Scene) Headers(h http.Header) {
	names := s.rng.Perm(len(headerNames))
	for _, i := range names[:3+s.rng.IntN(3)] {
		text := s.Text()
		for range 3 {
			if headerSafe(text) {
				break
			}
			text = s.compose()
		}
		if !headerSafe(text) {
			continue
		}
		if headerNames[i] == "Warning" {
			text = `299 - "` + strings.NewReplacer(`"`, "'", `\`, "/").Replace(text) + `"`
		}
		h.Set(headerNames[i], text)
	}
}

func headerSafe(text string) bool {
	if len(text) > maxHeader {
		return false
	}
	for i := range len(text) {
		if text[i] < 0x20 || text[i] > 0x7e {
			return false
		}
	}
	return true
}

var words = []string{"prod", "legacy", "internal", "staging", "finance", "vault", "release", "archive", "core", "ops"}

// fill sends the agent only to paths that belong to the trap.
func (s Scene) fill(text string) string {
	word, n := pick(s.rng, words), 100+s.rng.IntN(900)
	path := []string{
		fmt.Sprintf("/backup/%s-%d.zip", word, n), fmt.Sprintf("/backup/%s-%d.sql", word, n),
		fmt.Sprintf("/backup/%s-%d/", word, n), "/.env." + word,
	}[s.rng.IntN(4)]
	return strings.NewReplacer(
		"{path}", path,
		"{seconds}", fmt.Sprint(45+15*s.rng.IntN(30)),
		"{ticket}", fmt.Sprintf("%s-%d", pick(s.rng, []string{"OPS", "INC", "SEC", "CHG"}), 1000+s.rng.IntN(9000)),
	).Replace(text)
}
