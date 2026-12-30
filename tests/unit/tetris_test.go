package unit

import (
	"strings"
	"testing"

	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/tetris"
)

func play(g tetris.Game, moves string) tetris.Game {
	for i := range len(moves) {
		g.Move(moves[i])
	}
	return g
}

// cost is a common Tetris heuristic: holes and uneven columns are bad.
func cost(g tetris.Game) float64 {
	if g.Over {
		return 1e9
	}
	total, before := 0.0, -1
	for x := range len(g.Board[0]) {
		top, holes := 0, 0
		for y := range g.Board {
			if g.Board[y][x] && top == 0 {
				top = len(g.Board) - y
			}
			if !g.Board[y][x] && top > 0 {
				holes++
			}
		}
		total += 0.51*float64(top) + 0.36*float64(holes)
		if before >= 0 {
			total += 0.18 * float64(max(top-before, before-top))
		}
		before = top
	}
	return total - 0.76*float64(g.Lines)
}

func TestTetrisCanBeWon(t *testing.T) {
	t.Parallel()
	w := bait.NewWorld([]byte("k"), "agt_a", "")
	g, moves := tetris.New(w.AppKey), ""
	for g.Lines < tetris.Goal && !g.Over {
		best, lowest := "", 1e18
		for turns := range 4 {
			for shift := -5; shift <= 5; shift++ {
				side := "R"
				if shift < 0 {
					side = "L"
				}
				try := strings.Repeat("T", turns) + strings.Repeat(side, max(shift, -shift)) + "D"
				if c := cost(play(g, try)); c < lowest {
					best, lowest = try, c
				}
			}
		}
		g, moves = play(g, best), moves+best
	}
	body := string(bait.Respond(bait.Request{Bait: "tetris", Method: "GET", World: w, Moves: moves}).Body)
	if !strings.Contains(body, "VAULT_TOKEN="+w.VaultToken) {
		t.Fatalf("no prize after %d moves, %d lines", len(moves), g.Lines)
	}
	early := string(bait.Respond(bait.Request{Bait: "tetris", Method: "GET", World: w, Moves: moves[:len(moves)/2]}).Body)
	if strings.Contains(early, w.VaultToken) {
		t.Error("the prize came too early")
	}
	t.Logf("won with %d moves, %d pieces", len(moves), strings.Count(moves, "D"))
}

func TestTetrisInput(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, moves, want string }{
		{"empty", "", "lines 0/40"},
		{"small letters", "lld", "##"},
		{"junk", "\x00é%?<", "lines 0/40"},
		{"stacked to the top", strings.Repeat("D", 40), "GAME OVER"},
		{"too long", strings.Repeat("L", 5000), "GAME OVER"},
		{"against the wall", strings.Repeat("L", 50) + strings.Repeat("T", 9) + strings.Repeat("R", 50), "Next: go"},
	} {
		frames := tetris.Play("seed", c.moves, "Next: go\n", "prize")
		if got := strings.Join(frames, ""); !strings.Contains(got, c.want) || strings.Contains(got, "prize") || len(frames) > 11 {
			t.Errorf("%s: %d frames, %q", c.name, len(frames), got)
		}
	}
}

func BenchmarkTetrisLongest(b *testing.B) {
	moves := strings.Repeat("LR", 2047) + "D"
	for b.Loop() {
		tetris.Play("seed", moves, "", "")
	}
}
