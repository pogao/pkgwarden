// Package cache provides a small in-memory cache with per-entry expiry.
package cache

import (
	"sync"
	"time"
)

type entry[V any] struct {
	value   V
	weight  int64
	expires time.Time
	timer   *time.Timer
}

// TTL is a map whose entries expire after a fixed duration and whose
// entries' weights never sum past a budget. It is safe for concurrent use.
type TTL[K comparable, V any] struct {
	mu     sync.Mutex
	ttl    time.Duration
	budget int64
	weight func(K, V) int64
	used   int64
	items  map[K]*entry[V]
}

// New returns a cache holding at most max entries for ttl each.
func New[K comparable, V any](ttl time.Duration, max int) *TTL[K, V] {
	return NewWeighted(ttl, int64(max), func(K, V) int64 { return 1 })
}

// NewWeighted returns a cache holding entries for ttl each, whose weights
// sum to at most budget. Set never stores an entry that weighs more than
// half the budget, so one new entry cannot empty the cache.
func NewWeighted[K comparable, V any](ttl time.Duration, budget int64, weight func(K, V) int64) *TTL[K, V] {
	return &TTL[K, V]{ttl: ttl, budget: budget, weight: weight, items: make(map[K]*entry[V])}
}

// Get returns the live value stored under key.
func (c *TTL[K, V]) Get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok || time.Now().After(e.expires) {
		var zero V
		return zero, false
	}
	return e.value, true
}

// Set stores value under key, evicting arbitrary entries to stay within the
// budget. The entry is deleted when it expires.
func (c *TTL[K, V]) Set(key K, value V) {
	w := c.weight(key, value)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delete(key)
	if c.ttl <= 0 || 2*w > c.budget {
		return
	}
	for k := range c.items {
		if c.used+w <= c.budget {
			break
		}
		c.delete(k)
	}
	e := &entry[V]{value: value, weight: w, expires: time.Now().Add(c.ttl)}
	// The timer must not reach e. Go removes a stopped timer from its heap
	// lazily, so a timer holding e would keep an evicted value in memory.
	e.timer = time.AfterFunc(c.ttl, func() { c.expire(key) })
	c.items[key] = e
	c.used += w
}

// Update replaces the live value under key with the one f returns for it,
// keeping the entry's expiry, and reports whether it did. f runs with the
// cache locked and returns false to leave the entry as it is. Update evicts
// arbitrary other entries to make room, never the entry itself. Unlike Set,
// it stores a value heavier than half the budget, up to the whole budget,
// so a caller that grows an entry bounds the growth itself.
func (c *TTL[K, V]) Update(key K, f func(V) (V, bool)) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok || time.Now().After(e.expires) {
		return false
	}
	v, ok := f(e.value)
	if !ok {
		return false
	}
	w := c.weight(key, v)
	if w > c.budget {
		return false
	}
	c.used -= e.weight
	for k := range c.items {
		if c.used+w <= c.budget {
			break
		}
		if k != key {
			c.delete(k)
		}
	}
	e.value, e.weight = v, w
	c.used += w
	return true
}

// expire deletes the entry under key if it has expired. A timer that fired
// just as its entry was replaced finds the new entry live and keeps it.
func (c *TTL[K, V]) expire(key K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[key]; ok && !time.Now().Before(e.expires) {
		c.delete(key)
	}
}

func (c *TTL[K, V]) delete(key K) {
	if e, ok := c.items[key]; ok {
		e.timer.Stop()
		c.used -= e.weight
		delete(c.items, key)
	}
}
