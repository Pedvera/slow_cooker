// Package tarpit holds connections open while spending almost nothing on them:
// a held connection is one sleeping goroutine that wakes once per tick.
package tarpit

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

const tick = time.Second

type Pit struct {
	PageTime time.Duration // how long a small page takes in total
	Rate     int           // bytes per second for huge files
	MaxHold  time.Duration
	Limit    int64
	held     atomic.Int64
}

func (p *Pit) Held() int64 { return p.held.Load() }

// Enter reserves a slot. When the pit is full the caller must answer quickly instead.
func (p *Pit) Enter() bool {
	if p.held.Add(1) <= p.Limit {
		return true
	}
	p.held.Add(-1)
	return false
}

func (p *Pit) Leave() { p.held.Add(-1) }

// Page spreads a small body over PageTime.
func (p *Pit) Page(ctx context.Context, body []byte, write func([]byte) error) error {
	ticks := max(1, int(min(p.PageTime, p.MaxHold)/tick))
	chunk := max(1, (len(body)+ticks-1)/ticks)
	for len(body) > 0 {
		if err := Sleep(ctx, min(tick, p.PageTime)); err != nil {
			return err
		}
		n := min(chunk, len(body))
		if err := write(body[:n]); err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

// File trickles src from offset until it ends or MaxHold passes.
func (p *Pit) File(ctx context.Context, src io.ReaderAt, offset int64, write func([]byte) error) error {
	ctx, cancel := context.WithTimeout(ctx, p.MaxHold)
	defer cancel()
	buf := make([]byte, p.Rate)
	for {
		n, err := src.ReadAt(buf, offset)
		if n > 0 {
			if werr := write(buf[:n]); werr != nil {
				return werr
			}
			offset += int64(n)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := Sleep(ctx, tick); err != nil {
			return err
		}
	}
}

func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
