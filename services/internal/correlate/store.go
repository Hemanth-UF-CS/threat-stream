package correlate

import (
	"context"
	"strconv"
	"strings"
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
redis.call('LPUSH', lkey, ts .. ':' .. evidence)
redis.call('LTRIM', lkey, 0, 49)
local ttl = math.ceil(window / 1000) + 60
redis.call('EXPIRE', zkey, ttl)
redis.call('EXPIRE', lkey, ttl)
return redis.call('ZCARD', zkey)
`)

var suppressScript = redis.NewScript(`
local last = redis.call('HMGET', KEYS[1], 'ts', 'ev')
local ts, window, ev = tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3]
if last[1] then
  if last[2] == ev then return 1 end
  if ts - tonumber(last[1]) < window then return 0 end
end
redis.call('HSET', KEYS[1], 'ts', ts, 'ev', ev)
redis.call('PEXPIRE', KEYS[1], window + 60000)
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

func (r *Redis) Suppress(ctx context.Context, key, eventID string, ts time.Time, window time.Duration) (bool, error) {
	n, err := suppressScript.Run(ctx, r.rdb, []string{key}, strconv.FormatInt(ts.UnixMilli(), 10),
		strconv.FormatInt(window.Milliseconds(), 10), eventID).Int()
	return n == 1, err
}

func (r *Redis) Evidence(ctx context.Context, key string, n int, since time.Time) ([]string, error) {
	raw, err := r.rdb.LRange(ctx, key+":ev", 0, int64(n-1)).Result()
	if err != nil {
		return nil, err
	}
	return inWindow(raw, since), nil
}

// inWindow keeps "ts:id" entries at or after since and returns their ids.
func inWindow(raw []string, since time.Time) []string {
	cut := since.UnixMilli()
	var out []string
	for _, e := range raw {
		ts, id, ok := strings.Cut(e, ":")
		if !ok {
			continue
		}
		if t, err := strconv.ParseInt(ts, 10, 64); err == nil && t >= cut {
			out = append(out, id)
		}
	}
	return out
}

// ---- in-memory ---------------------------------------------------------------

// Memory implements Store in process memory, for tests and single-node runs.
type Memory struct {
	mu   sync.Mutex
	sets map[string]map[string]int64
	ev   map[string][]string
	last map[string]fired
}

type fired struct {
	ts int64
	ev string
}

func NewMemory() *Memory {
	return &Memory{sets: map[string]map[string]int64{}, ev: map[string][]string{}, last: map[string]fired{}}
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
	l := append([]string{strconv.FormatInt(t, 10) + ":" + evidence}, m.ev[key]...)
	if len(l) > 50 {
		l = l[:50]
	}
	m.ev[key] = l
	return len(s), nil
}

func (m *Memory) Mark(ctx context.Context, key, sub, evidence string, ts time.Time, window time.Duration) (int, error) {
	return m.Count(ctx, key, sub, evidence, ts, window)
}

func (m *Memory) Suppress(_ context.Context, key, eventID string, ts time.Time, window time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := ts.UnixMilli()
	if last, ok := m.last[key]; ok {
		if last.ev == eventID {
			return true, nil
		}
		if t-last.ts < window.Milliseconds() {
			return false, nil
		}
	}
	m.last[key] = fired{t, eventID}
	return true, nil
}

func (m *Memory) Evidence(_ context.Context, key string, n int, since time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.ev[key]
	if len(l) > n {
		l = l[:n]
	}
	return inWindow(l, since), nil
}
