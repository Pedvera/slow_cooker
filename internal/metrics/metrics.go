// Package metrics holds process-wide operational counters for the Prometheus plugin.
package metrics

import (
	"sync"
	"sync/atomic"
)

var counters sync.Map // name -> *atomic.Int64

// Add increases a named counter by n.
func Add(name string, n int64) {
	v, _ := counters.LoadOrStore(name, new(atomic.Int64))
	v.(*atomic.Int64).Add(n)
}

// Snapshot copies the current counter values.
func Snapshot() map[string]int64 {
	out := map[string]int64{}
	counters.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}
