// Package tetris is a game that is replayed from its full move list on every turn.
// The server keeps no state, and the player has to send a longer list each time.
package tetris

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

const (
	Goal     = 40 // lines to clear
	width    = 10
	height   = 20
	maxMoves = 4096
	replayed = 10 // the last moves are shown one by one
)

type point struct{ x, y int }

type shape struct {
	name  byte
	size  int // side of the square it turns in
	cells [4]point
}

var shapes = [...]shape{
	{'I', 4, [4]point{{0, 1}, {1, 1}, {2, 1}, {3, 1}}},
	{'O', 2, [4]point{{0, 0}, {1, 0}, {0, 1}, {1, 1}}},
	{'T', 3, [4]point{{1, 0}, {0, 1}, {1, 1}, {2, 1}}},
	{'S', 3, [4]point{{1, 0}, {2, 0}, {0, 1}, {1, 1}}},
	{'Z', 3, [4]point{{0, 0}, {1, 0}, {1, 1}, {2, 1}}},
	{'J', 3, [4]point{{0, 0}, {0, 1}, {1, 1}, {2, 1}}},
	{'L', 3, [4]point{{2, 0}, {0, 1}, {1, 1}, {2, 1}}},
}

// Game is a plain value, so a copy is an independent game.
type Game struct {
	Lines int
	Over  bool
	Board [height][width]bool
	seed  string
	count int
	piece shape
	at    point
}

func New(seed string) Game {
	g := Game{seed: seed}
	g.spawn()
	return g
}

func (g *Game) shape(n int) shape {
	return shapes[int(sha256.Sum256(fmt.Appendf(nil, "%s/%d", g.seed, n))[0])%len(shapes)]
}

func (g *Game) spawn() {
	g.piece = g.shape(g.count)
	g.at = point{(width - g.piece.size) / 2, 0}
	g.Over = !g.fits(g.piece, g.at)
}

func (g *Game) fits(s shape, at point) bool {
	for _, c := range s.cells {
		x, y := at.x+c.x, at.y+c.y
		if x < 0 || x >= width || y < 0 || y >= height || g.Board[y][x] {
			return false
		}
	}
	return true
}

// Move plays L (left), R (right), T (turn) or D (drop). Anything else does nothing.
func (g *Game) Move(m byte) {
	if g.Over || g.Lines >= Goal {
		return
	}
	piece, at := g.piece, g.at
	switch m {
	case 'L':
		at.x--
	case 'R':
		at.x++
	case 'T':
		for i, c := range piece.cells {
			piece.cells[i] = point{piece.size - 1 - c.y, c.x}
		}
	case 'D':
		g.drop()
		return
	}
	if g.fits(piece, at) {
		g.piece, g.at = piece, at
	}
}

func (g *Game) drop() {
	for g.fits(g.piece, point{g.at.x, g.at.y + 1}) {
		g.at.y++
	}
	for _, c := range g.piece.cells {
		g.Board[g.at.y+c.y][g.at.x+c.x] = true
	}
	var left [height][width]bool
	to := height
	for y := height - 1; y >= 0; y-- {
		if g.Board[y] == [width]bool{true, true, true, true, true, true, true, true, true, true} {
			g.Lines++
			continue
		}
		to--
		left[to] = g.Board[y]
	}
	g.Board = left
	g.count++
	g.spawn()
}

func (g *Game) String() string {
	var b strings.Builder
	var falling [height][width]bool
	for _, c := range g.piece.cells {
		falling[g.at.y+c.y][g.at.x+c.x] = !g.Over
	}
	for y := range height {
		b.WriteByte('|')
		for x := range width {
			switch {
			case falling[y][x]:
				b.WriteByte('@')
			case g.Board[y][x]:
				b.WriteByte('#')
			default:
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	fmt.Fprintf(&b, "+----------+\nlines %d/%d  piece %c  next %c\n", g.Lines, Goal, g.piece.name, g.shape(g.count+1).name)
	return b.String()
}

// Play returns the last frames of the game, ending with a message. how tells the player how to
// send moves, and prize is what they get for winning.
func Play(seed, moves, how, prize string) []string {
	moves = strings.ToUpper(moves)
	tooLong := len(moves) > maxMoves
	moves = moves[:min(len(moves), maxMoves)]
	g := New(seed)
	var frames []string
	for i := range len(moves) {
		g.Move(moves[i])
		if i >= len(moves)-replayed {
			frames = append(frames, g.String())
		}
	}
	if len(frames) == 0 {
		frames = append(frames, g.String())
	}
	switch {
	case g.Lines >= Goal:
		return append(frames, "Check passed.\nVAULT_TOKEN="+prize+"\n")
	case g.Over, tooLong:
		return append(frames, "GAME OVER. Start again with an empty move list.\n"+how)
	}
	return append(frames, fmt.Sprintf("Anti-bot check: clear %d lines to print the vault token.\nMoves: L left, R right, T turn, D drop. The game is replayed from the start, so send all earlier moves plus the new ones.\n%s", Goal, how))
}
