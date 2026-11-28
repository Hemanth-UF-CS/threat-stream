package anomaly

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
)

// Finding is one anomaly. Detector ids double as rule ids on alerts.
type Finding struct {
	Detector  string
	Title     string
	Technique string
	Level     string
	Score     float64
	Entity    string
	Reason    string
}

// State persists per-entity baselines outside the worker so a partition
// that moves to another worker keeps its history.
type State interface {
	Get(ctx context.Context, key string) ([]byte, error) // nil, nil when absent
	Set(ctx context.Context, key string, val []byte, ttl time.Duration) error
}

type Detectors struct {
	State  State
	Forest *IsolationForest
	// Tunables
	TravelKmh      float64 // impossible-travel speed
	TravelMinKm    float64
	HourMinLogins  int
	HourMaxProb    float64
	EgressMinFlows int
	EgressZ        float64
}

func NewDetectors(st State, forest *IsolationForest) *Detectors {
	return &Detectors{State: st, Forest: forest, TravelKmh: 900, TravelMinKm: 500, HourMinLogins: 20, HourMaxProb: 0.01,
		EgressMinFlows: 30, EgressZ: 6}
}

// Observe runs every detector applicable to the event.
func (d *Detectors) Observe(ctx context.Context, e *event.Event) ([]Finding, error) {
	var out []Finding
	switch e.Category {
	case event.Auth:
		if e.Outcome != "success" || e.User == "" {
			return nil, nil
		}
		if f, err := d.travel(ctx, e); err != nil {
			return out, err
		} else if f != nil {
			out = append(out, *f)
		}
		if f, err := d.loginHour(ctx, e); err != nil {
			return out, err
		} else if f != nil {
			out = append(out, *f)
		}
	case event.Network:
		if e.Host == "" || e.DstIP == "" || isInternal(e.DstIP) {
			return nil, nil
		}
		if d.Forest != nil {
			x := Features(e)
			if s := d.Forest.Score(x); s >= d.Forest.Threshold {
				why := fmt.Sprintf("forest score %.3f (threshold %.3f)", s, d.Forest.Threshold)
				if feat := d.Forest.OutsideEnvelope(x); feat != "" {
					why = feat + " far outside the training range"
				}
				out = append(out, Finding{Detector: "anomaly-iforest", Title: "Anomalous network flow (Isolation Forest)",
					Technique: "T1048", Level: "high", Score: s, Entity: "host=" + e.Host,
					Reason: fmt.Sprintf("flow to %s:%d with %d bytes out: %s", e.DstIP, e.DstPort, e.Bytes, why)})
			}
		}
		if f, err := d.egress(ctx, e); err != nil {
			return out, err
		} else if f != nil {
			out = append(out, *f)
		}
	}
	return out, nil
}

// ---- impossible travel ------------------------------------------------------

type lastLogin struct {
	Lat, Lon float64
	TS       int64
	Country  string
}

func (d *Detectors) travel(ctx context.Context, e *event.Event) (*Finding, error) {
	lat, err1 := strconv.ParseFloat(e.Fields["geo.lat"], 64)
	lon, err2 := strconv.ParseFloat(e.Fields["geo.lon"], 64)
	if err1 != nil || err2 != nil {
		return nil, nil
	}
	key := "geo:" + e.User
	var prev lastLogin
	found, err := d.load(ctx, key, &prev)
	if err != nil {
		return nil, err
	}
	cur := lastLogin{Lat: lat, Lon: lon, TS: e.Time.UnixMilli(), Country: e.Fields["geo.country"]}
	if !found || cur.TS >= prev.TS {
		if err := d.save(ctx, key, cur, 30*24*time.Hour); err != nil {
			return nil, err
		}
	}
	if !found || cur.TS <= prev.TS {
		return nil, nil
	}
	km := haversine(prev.Lat, prev.Lon, lat, lon)
	hours := float64(cur.TS-prev.TS) / 3.6e6
	if km < d.TravelMinKm {
		return nil, nil
	}
	speed := km / math.Max(hours, 1.0/60)
	if speed < d.TravelKmh {
		return nil, nil
	}
	return &Finding{Detector: "anomaly-impossible-travel", Title: "Impossible travel", Technique: "T1078", Level: "high",
		Score: speed, Entity: "user=" + e.User,
		Reason: fmt.Sprintf("logins from %s and %s %.0f km apart within %.0f minutes (%.0f km/h)", prev.Country,
			cur.Country, km, hours*60, speed)}, nil
}

func haversine(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371.0
	rad := math.Pi / 180
	dlat, dlon := (lat2-lat1)*rad, (lon2-lon1)*rad
	a := math.Sin(dlat/2)*math.Sin(dlat/2) + math.Cos(lat1*rad)*math.Cos(lat2*rad)*math.Sin(dlon/2)*math.Sin(dlon/2)
	return 2 * r * math.Asin(math.Sqrt(a))
}

// ---- login hour baseline -------------------------------------------------------

type hourProfile struct {
	Counts [24]float64
	Total  float64
}

func (d *Detectors) loginHour(ctx context.Context, e *event.Event) (*Finding, error) {
	key := "hours:" + e.User
	var p hourProfile
	if _, err := d.load(ctx, key, &p); err != nil {
		return nil, err
	}
	h := e.Time.UTC().Hour()
	var f *Finding
	if p.Total >= float64(d.HourMinLogins) {
		// Additively smoothed probability (alpha 0.1 per hour bin; add-one
		// smoothing would need ~76 logins before anything could score below
		// 1%), pooled with neighbouring hours so "usually 9-17, today 18:05"
		// is not an anomaly.
		near := p.Counts[h] + 0.5*(p.Counts[(h+23)%24]+p.Counts[(h+1)%24])
		prob := (near + 0.1) / (p.Total + 2.4)
		if prob < d.HourMaxProb {
			f = &Finding{Detector: "anomaly-login-hour", Title: "Login at an unusual hour for this user", Technique: "T1078",
				Level: "medium", Score: 1 - prob, Entity: "user=" + e.User,
				Reason: fmt.Sprintf("login at %02d:00 UTC; %.0f of %.0f past logins were near this hour", h, near, p.Total)}
		}
	}
	// exponential decay keeps the profile adaptive (half-life ~ 350 logins)
	for i := range p.Counts {
		p.Counts[i] *= 0.998
	}
	p.Total = p.Total*0.998 + 1
	p.Counts[h]++
	return f, d.save(ctx, key, p, 60*24*time.Hour)
}

// ---- egress baseline ---------------------------------------------------------

type welford struct {
	N    float64
	Mean float64
	M2   float64
}

func (d *Detectors) egress(ctx context.Context, e *event.Event) (*Finding, error) {
	key := "egress:" + e.Host
	var w welford
	if _, err := d.load(ctx, key, &w); err != nil {
		return nil, err
	}
	x := math.Log1p(float64(e.Bytes))
	var f *Finding
	if w.N >= float64(d.EgressMinFlows) {
		sd := math.Sqrt(w.M2 / (w.N - 1))
		if sd > 0 {
			if z := (x - w.Mean) / sd; z >= d.EgressZ {
				f = &Finding{Detector: "anomaly-egress", Title: "Outbound volume far above host baseline", Technique: "T1048",
					Level: "medium", Score: z, Entity: "host=" + e.Host,
					Reason: fmt.Sprintf("%d bytes to %s is %.1f standard deviations above this host's usual flow size", e.Bytes, e.DstIP, z)}
			}
		}
	}
	if f == nil { // do not let the outlier itself drag the baseline up
		w.N++
		delta := x - w.Mean
		w.Mean += delta / w.N
		w.M2 += delta * (x - w.Mean)
	}
	return f, d.save(ctx, key, w, 30*24*time.Hour)
}

// ---- state helpers -------------------------------------------------------------

func (d *Detectors) load(ctx context.Context, key string, v any) (bool, error) {
	b, err := d.State.Get(ctx, key)
	if err != nil || b == nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

func (d *Detectors) save(ctx context.Context, key string, v any, ttl time.Duration) error {
	b, _ := json.Marshal(v)
	return d.State.Set(ctx, key, b, ttl)
}

var internalNets = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("127.0.0.0/8")}

func isInternal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range internalNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ---- state backends --------------------------------------------------------------

type RedisState struct{ rdb redis.UniversalClient }

func NewRedisState(rdb redis.UniversalClient) *RedisState { return &RedisState{rdb: rdb} }

func (r *RedisState) Get(ctx context.Context, key string) ([]byte, error) {
	b, err := r.rdb.Get(ctx, "an:"+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return b, err
}

func (r *RedisState) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	return r.rdb.Set(ctx, "an:"+key, val, ttl).Err()
}

type MemState struct {
	mu sync.Mutex
	m  map[string][]byte
}

func NewMemState() *MemState { return &MemState{m: map[string][]byte{}} }

func (s *MemState) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[key], nil
}

func (s *MemState) Set(_ context.Context, key string, val []byte, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = val
	return nil
}
