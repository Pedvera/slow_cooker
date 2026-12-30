package agents

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/redis/go-redis/v9"
)

const maxLog = 32 << 20

type Memory struct{}

func (Memory) Load() ([]Agent, []Event, error) { return nil, nil, nil }
func (Memory) Save([]Agent, []Event) error     { return nil }
func (Memory) Close() error                    { return nil }

// File appends JSON lines. The last line for an agent wins on load.
type File struct{ Dir string }

func (f File) agentsPath() string { return filepath.Join(f.Dir, "agents.jsonl") }
func (f File) eventsPath() string { return filepath.Join(f.Dir, "events.jsonl") }

func (f File) Load() ([]Agent, []Event, error) {
	lines, err := readLines[Agent](f.agentsPath())
	if err != nil {
		return nil, nil, err
	}
	latest := map[string]Agent{}
	for _, a := range lines {
		latest[a.ID] = a
	}
	var out []Agent
	for _, a := range latest {
		if time.Since(a.LastSeen) < Retention {
			out = append(out, a)
		}
	}
	events, err := readLines[Event](f.eventsPath())
	return out, events, err
}

func (f File) Save(agents []Agent, events []Event) error {
	if err := appendLines(f.agentsPath(), agents); err != nil {
		return err
	}
	if err := appendLines(f.eventsPath(), events); err != nil {
		return err
	}
	if size(f.eventsPath()) > maxLog {
		if err := os.Rename(f.eventsPath(), f.eventsPath()+".1"); err != nil {
			return err
		}
	}
	if size(f.agentsPath()) > maxLog {
		return f.compact()
	}
	return nil
}

func (f File) compact() error {
	agents, _, err := f.Load()
	if err != nil {
		return err
	}
	tmp := f.agentsPath() + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := appendLines(tmp, agents); err != nil {
		return err
	}
	return os.Rename(tmp, f.agentsPath())
}

func (f File) Close() error { return nil }

func size(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func readLines[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var v T
		// A crash can cut the last line short; the rest of the log is still good.
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out, sc.Err()
}

func appendLines[T any](path string, items []T) error {
	if len(items) == 0 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, v := range items {
		if err := enc.Encode(v); err != nil {
			f.Close()
			return err
		}
	}
	return errors.Join(w.Flush(), f.Close())
}

const (
	redisAgent  = "slow_cooker:agent:"
	redisEvents = "slow_cooker:events"
	redisWait   = 10 * time.Second
)

type Redis struct{ client *redis.Client }

func NewRedis(url string) (Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return Redis{}, fmt.Errorf("redis url: %w", err)
	}
	return Redis{redis.NewClient(opt)}, nil
}

func (r Redis) Load() ([]Agent, []Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisWait)
	defer cancel()
	var out []Agent
	var cursor uint64
	for {
		keys, next, err := r.client.Scan(ctx, cursor, redisAgent+"*", 1000).Result()
		if err != nil {
			return nil, nil, fmt.Errorf("redis: %w", err)
		}
		if len(keys) > 0 {
			values, err := r.client.MGet(ctx, keys...).Result()
			if err != nil {
				return nil, nil, fmt.Errorf("redis: %w", err)
			}
			for _, v := range values {
				var a Agent
				if s, ok := v.(string); ok && json.Unmarshal([]byte(s), &a) == nil {
					out = append(out, a)
				}
			}
		}
		if cursor = next; cursor == 0 {
			break
		}
	}
	raw, err := r.client.LRange(ctx, redisEvents, 0, -1).Result()
	if err != nil {
		return nil, nil, fmt.Errorf("redis: %w", err)
	}
	var events []Event
	for _, s := range raw {
		var e Event
		if json.Unmarshal([]byte(s), &e) == nil {
			events = append(events, e)
		}
	}
	return out, events, nil
}

func (r Redis) Save(agents []Agent, events []Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisWait)
	defer cancel()
	_, err := r.client.TxPipelined(ctx, func(p redis.Pipeliner) error {
		for _, a := range agents {
			data, err := json.Marshal(a)
			if err != nil {
				return err
			}
			p.Set(ctx, redisAgent+a.ID, data, Retention)
		}
		for _, e := range events {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			p.RPush(ctx, redisEvents, data)
		}
		p.LTrim(ctx, redisEvents, -maxEvents, -1)
		return nil
	})
	return err
}

func (r Redis) Close() error { return r.client.Close() }
