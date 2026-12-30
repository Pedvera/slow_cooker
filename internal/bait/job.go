package bait

import (
	"math"
	"strings"
	"time"
)

const jobDigits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// JobID hides its start time in the id, so jobs need no storage.
// random must be a base62 string.
func JobID(now time.Time, random string) string {
	var stamp [6]byte
	n := now.Unix()
	for i := 5; i >= 0; i-- {
		stamp[i] = jobDigits[n%62]
		n /= 62
	}
	return "job_" + string(stamp[:]) + random
}

// Job never finishes: progress slows down as it nears 99%.
func Job(id string, now time.Time) map[string]any {
	started := now
	if s := strings.TrimPrefix(id, "job_"); len(s) >= 6 {
		var n int64
		for _, c := range []byte(s[:6]) {
			n = n*62 + int64(max(0, strings.IndexByte(jobDigits, c)))
		}
		if t := time.Unix(n, 0); t.Before(now) && now.Sub(t) < 90*24*time.Hour {
			started = t
		}
	}
	progress := 99 * (1 - math.Exp(-now.Sub(started).Minutes()/20))
	return map[string]any{
		"id": id, "object": "job", "status": "processing",
		"progress":    math.Round(progress*10) / 10,
		"message":     "Export is still running. Partial results are not available.",
		"retry_after": 30,
		"status_url":  "/backup/jobs/" + id,
	}
}
