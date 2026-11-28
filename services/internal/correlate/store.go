package correlate

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// ---- Redis -----------------------------------------------------------------

// countScript: ZADD member with score ts (keeping the newest score), drop
// members older than ts-window, append evidence to a capped list, return
// ZCARD. Keys expire a window after the last write so idle groups vanish.
var countScript = redis.NewScript(`
local zkey, lkey = KEYS[1], KEYS[2]
local member, evidence = ARGV[1], ARGV[2]
local ts, window = tonumber(ARGV[3]), tonumber(ARGV[4])
local cur = redis.call('ZSCORE', zkey, member)
if (not cur) or tonumber(cur) < ts then redis.call('ZADD', zkey, ts, member) end
redis.call('ZREMRANGEBYSCORE', zkey, '-inf', ts - window)
redis.call('LPUSH', lkey, evidence)
redis.call('LTRIM', lkey, 0, 49)
local ttl = math.ceil(window / 1000) + 60
redis.call('EXPIRE', zkey, ttl)
redis.call('EXPIRE', lkey, ttl)
return redis.call('ZCARD', zkey)
`)

var suppressScript = redis.NewScript(`
local last = redis.call('GET', KEYS[1])
local ts, window = tonumber(ARGV[1]), tonumber(ARGV[2])
if last and ts - tonumber(last) < window then return 0 end
redis.call('SET', KEYS[1], ts, 'PX', window + 60000)
return 1
`)

type Redis struct {
	rdb redis.UniversalClient
}

func NewRedis(rdb redis.UniversalClient) *Redis { return &Redis{rdb: rdb} }

func (r *Redis) Count(ctx context.Context, key, member, evidence string, ts time.Time, window time.Duration) (int, error) {
	n, err := countScript.Run(ctx, r.rdb, []string{key, key + ":ev"}, member, evidence,
		strconv.FormatInt(ts.UnixMilli(), 10), strconv.FormatInt(window.Milliseconds(), 10)).Int()
	return n, err
}

func (r *Redis) Mark(ctx context.Context, key, sub, evidence string, ts time.Time, window time.Duration) (int, error) {
	// same shape as Count with sub-rule names as members
	return r.Count(ctx, key, sub, evidence, ts, window)
}

func (r *Redis) Suppress(ctx context.Context, key string, ts time.Time, window time.Duration) (bool, error) {
	n, err := suppressScript.Run(ctx, r.rdb, []string{key}, strconv.FormatInt(ts.UnixMilli(), 10),
		strconv.FormatInt(window.Milliseconds(), 10)).Int()
	return n == 1, err
}

func (r *Redis) Evidence(ctx context.Context, key string, n int) ([]string, error) {
	return r.rdb.LRange(ctx, key+":ev", 0, int64(n-1)).Result()
}

// ---- in-memory ---------------------------------------------------------------

// Memory implements Store in process memory, for tests and single-node runs.
type Memory struct {
	mu   sync.Mutex
	sets map[string]map[string]int64
	ev   map[string][]string
	last map[string]int64
}

func NewMemory() *Memory {
	return &Memory{sets: map[string]map[string]int64{}, ev: map[string][]string{}, last: map[string]int64{}}
}

func (m *Memory) Count(_ context.Context, key, member, evidence string, ts time.Time, window time.Duration) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sets[key]
	if s == nil {
		s = map[string]int64{}
		m.sets[key] = s
	}
	t := ts.UnixMilli()
	if cur, ok := s[member]; !ok || cur < t {
		s[member] = t
	}
	cutoff := t - window.Milliseconds()
	for k, v := range s {
		if v <= cutoff {
			delete(s, k)
		}
	}
	l := append([]string{evidence}, m.ev[key]...)
	if len(l) > 50 {
		l = l[:50]
	}
	m.ev[key] = l
	return len(s), nil
}

func (m *Memory) Mark(ctx context.Context, key, sub, evidence string, ts time.Time, window time.Duration) (int, error) {
	return m.Count(ctx, key, sub, evidence, ts, window)
}

func (m *Memory) Suppress(_ context.Context, key string, ts time.Time, window time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := ts.UnixMilli()
	if last, ok := m.last[key]; ok && t-last < window.Milliseconds() {
		return false, nil
	}
	m.last[key] = t
	return true, nil
}

func (m *Memory) Evidence(_ context.Context, key string, n int) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.ev[key]
	if len(l) > n {
		l = l[:n]
	}
	return append([]string(nil), l...), nil
}
