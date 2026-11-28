package anomaly

import (
	"context"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// CachedState fronts Redis with a per-worker cache. Reads hit memory after
// the first lookup of an entity; writes are buffered and flushed to Redis
// in one pipeline per Kafka batch, before offsets are committed.
//
// Correctness relies on partition ownership: events for an entity arrive on
// one partition, owned by one worker. On rebalance the worker flushes and
// drops the cache (Invalidate), so a new owner always starts from Redis.
// Entities that appear on more than one partition (a host used by two
// users) can lose an update under concurrent writes; for running baselines
// that costs one sample, not correctness of alerts.
type CachedState struct {
	rdb   redis.UniversalClient
	mu    sync.Mutex
	vals  map[string][]byte // nil value = known absent
	dirty map[string]cachedWrite
	max   int
}

type cachedWrite struct {
	val []byte
	ttl time.Duration
}

func NewCachedState(rdb redis.UniversalClient, max int) *CachedState {
	return &CachedState{rdb: rdb, vals: map[string][]byte{}, dirty: map[string]cachedWrite{}, max: max}
}

func (c *CachedState) Get(ctx context.Context, key string) ([]byte, error) {
	c.mu.Lock()
	v, ok := c.vals[key]
	c.mu.Unlock()
	if ok {
		return v, nil
	}
	b, err := NewRedisState(c.rdb).Get(ctx, key)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if _, written := c.vals[key]; !written { // a concurrent Set wins over our stale read
		c.vals[key] = b
	}
	v = c.vals[key]
	c.mu.Unlock()
	return v, nil
}

func (c *CachedState) Set(_ context.Context, key string, val []byte, ttl time.Duration) error {
	c.mu.Lock()
	c.vals[key] = val
	c.dirty[key] = cachedWrite{val, ttl}
	c.mu.Unlock()
	return nil
}

// Flush writes buffered updates to Redis in one pipeline.
func (c *CachedState) Flush(ctx context.Context) error {
	c.mu.Lock()
	pending := c.dirty
	c.dirty = map[string]cachedWrite{}
	c.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	pipe := c.rdb.Pipeline()
	for k, w := range pending {
		pipe.Set(ctx, "an:"+k, w.val, w.ttl)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		// put them back so the next flush retries
		c.mu.Lock()
		for k, w := range pending {
			if _, newer := c.dirty[k]; !newer {
				c.dirty[k] = w
			}
		}
		c.mu.Unlock()
		return err
	}
	c.mu.Lock()
	if len(c.vals) > c.max {
		c.vals = map[string][]byte{} // crude bound; everything durable is in Redis
	}
	c.mu.Unlock()
	return nil
}

// Invalidate flushes, then forgets everything (partition ownership changed).
func (c *CachedState) Invalidate(ctx context.Context) error {
	err := c.Flush(ctx)
	c.mu.Lock()
	c.vals = map[string][]byte{}
	c.mu.Unlock()
	return err
}
