// Package store persists events and alerts in ClickHouse and serves the
// queries the API needs.
//
// Both tables are ReplacingMergeTree keyed on deterministic ids, so the
// at-least-once delivery from Kafka (a batch re-inserted after a crash)
// collapses to one row per id. Queries that must be exact use uniqExact(id)
// or FINAL; dashboards tolerate the short window before merges.
package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/mitre"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
)

var schema = []string{
	`CREATE TABLE IF NOT EXISTS events (
		id String,
		ts DateTime64(3, 'UTC'),
		ingested_at DateTime64(3, 'UTC'),
		category LowCardinality(String),
		source LowCardinality(String),
		host String,
		user String,
		src_ip String,
		dst_ip String,
		dst_port UInt16,
		bytes Int64,
		action LowCardinality(String),
		outcome LowCardinality(String),
		fields Map(String, String),
		labels Map(String, String),
		INDEX idx_user user TYPE bloom_filter GRANULARITY 4,
		INDEX idx_host host TYPE bloom_filter GRANULARITY 4,
		INDEX idx_id id TYPE bloom_filter GRANULARITY 4
	) ENGINE = ReplacingMergeTree(ingested_at)
	PARTITION BY toYYYYMMDD(ts)
	ORDER BY (category, ts, id)
	TTL toDateTime(ts) + INTERVAL 30 DAY`,
	`CREATE TABLE IF NOT EXISTS alerts (
		id String,
		rule_id LowCardinality(String),
		title String,
		level LowCardinality(String),
		kind LowCardinality(String),
		techniques Array(String),
		technique_names Array(String),
		tactics Array(String),
		entity String,
		host String,
		user String,
		src_ip String,
		event_time DateTime64(3, 'UTC'),
		ingested_at DateTime64(3, 'UTC'),
		created_at DateTime64(3, 'UTC'),
		event_ids Array(String),
		count UInt32,
		score Float64,
		reason String,
		labels Map(String, String),
		status LowCardinality(String) DEFAULT 'open'
	) ENGINE = ReplacingMergeTree(created_at)
	ORDER BY id`,
	`CREATE TABLE IF NOT EXISTS investigations (
		alert_id String,
		created_at DateTime64(3, 'UTC'),
		model String,
		mode LowCardinality(String),
		report String
	) ENGINE = ReplacingMergeTree(created_at)
	ORDER BY alert_id`,
}

type ClickHouse struct {
	conn driver.Conn
}

func Open(ctx context.Context, addr, database string) (*ClickHouse, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr:         []string{addr},
		Auth:         clickhouse.Auth{Database: "default"},
		DialTimeout:  5 * time.Second,
		Compression:  &clickhouse.Compression{Method: clickhouse.CompressionLZ4},
		MaxOpenConns: 16,
	})
	if err != nil {
		return nil, err
	}
	if err := conn.Ping(ctx); err != nil {
		return nil, err
	}
	if database != "" && database != "default" {
		if err := conn.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+quoteIdent(database)); err != nil {
			return nil, err
		}
		_ = conn.Close()
		conn, err = clickhouse.Open(&clickhouse.Options{Addr: []string{addr}, Auth: clickhouse.Auth{Database: database},
			DialTimeout: 5 * time.Second, Compression: &clickhouse.Compression{Method: clickhouse.CompressionLZ4}, MaxOpenConns: 16})
		if err != nil {
			return nil, err
		}
	}
	for _, q := range schema {
		if err := conn.Exec(ctx, q); err != nil {
			return nil, fmt.Errorf("schema: %w", err)
		}
	}
	return &ClickHouse{conn: conn}, nil
}

func quoteIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "") + "`" }

func (c *ClickHouse) Close() error { return c.conn.Close() }

func (c *ClickHouse) InsertEvents(ctx context.Context, evs []*event.Event) error {
	if len(evs) == 0 {
		return nil
	}
	b, err := c.conn.PrepareBatch(ctx, "INSERT INTO events")
	if err != nil {
		return err
	}
	for _, e := range evs {
		fields := map[string]string(e.Fields)
		if fields == nil {
			fields = map[string]string{}
		}
		labels := e.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		port := uint16(min(max(e.DstPort, 0), 65535)) //nolint:gosec // clamped to the uint16 range
		if err := b.Append(e.ID, e.Time, e.Ingested, string(e.Category), e.Source, e.Host, e.User, e.SrcIP, e.DstIP,
			port, e.Bytes, e.Action, e.Outcome, fields, labels); err != nil {
			_ = b.Abort()
			return err
		}
	}
	return b.Send()
}

func (c *ClickHouse) InsertAlerts(ctx context.Context, as []pipeline.Alert) error {
	if len(as) == 0 {
		return nil
	}
	b, err := c.conn.PrepareBatch(ctx, "INSERT INTO alerts (id, rule_id, title, level, kind, techniques, technique_names, tactics, entity, host, user, src_ip, event_time, ingested_at, created_at, event_ids, count, score, reason, labels)")
	if err != nil {
		return err
	}
	for _, a := range as {
		ids, names := make([]string, len(a.Techniques)), make([]string, len(a.Techniques))
		for i, t := range a.Techniques {
			ids[i], names[i] = t.ID, t.Name
		}
		labels := a.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		count := uint32(min(max(a.Count, 0), 1<<31)) //nolint:gosec // clamped to a non-negative range
		if err := b.Append(a.ID, a.RuleID, a.Title, a.Level, a.Kind, ids, names, nz(a.Tactics), a.Entity, a.Host, a.User, a.SrcIP,
			a.EventTime, a.IngestedAt, a.CreatedAt, nz(a.EventIDs), count, a.Score, a.Reason, labels); err != nil {
			_ = b.Abort()
			return err
		}
	}
	return b.Send()
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- queries ------------------------------------------------------------------

type AlertQuery struct {
	Since     time.Time
	Level     string
	Technique string
	RuleID    string
	Entity    string
	Limit     int
}

const alertCols = `id, rule_id, title, level, kind, techniques, technique_names, tactics, entity, host, user, src_ip,
	event_time, ingested_at, created_at, event_ids, count, score, reason, labels`

func (c *ClickHouse) Alerts(ctx context.Context, q AlertQuery) ([]pipeline.Alert, error) {
	where := []string{"created_at >= ?"}
	args := []any{q.Since}
	if q.Level != "" {
		where, args = append(where, "level = ?"), append(args, q.Level)
	}
	if q.Technique != "" {
		where, args = append(where, "has(techniques, ?)"), append(args, q.Technique)
	}
	if q.RuleID != "" {
		where, args = append(where, "rule_id = ?"), append(args, q.RuleID)
	}
	if q.Entity != "" {
		where, args = append(where, "(entity = ? OR host = ? OR user = ?)"), append(args, q.Entity, q.Entity, q.Entity)
	}
	limit := q.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := c.conn.Query(ctx, "SELECT "+alertCols+" FROM alerts FINAL WHERE "+strings.Join(where, " AND ")+
		fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d", limit), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanAlerts(rows)
}

func (c *ClickHouse) Alert(ctx context.Context, id string) (*pipeline.Alert, error) {
	rows, err := c.conn.Query(ctx, "SELECT "+alertCols+" FROM alerts FINAL WHERE id = ? LIMIT 1", id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	as, err := scanAlerts(rows)
	if err != nil || len(as) == 0 {
		return nil, err
	}
	return &as[0], nil
}

func scanAlerts(rows driver.Rows) ([]pipeline.Alert, error) {
	var out []pipeline.Alert
	for rows.Next() {
		var a pipeline.Alert
		var ids, names []string
		var count uint32
		if err := rows.Scan(&a.ID, &a.RuleID, &a.Title, &a.Level, &a.Kind, &ids, &names, &a.Tactics, &a.Entity, &a.Host,
			&a.User, &a.SrcIP, &a.EventTime, &a.IngestedAt, &a.CreatedAt, &a.EventIDs, &count, &a.Score, &a.Reason,
			&a.Labels); err != nil {
			return nil, err
		}
		a.Count = int(count)
		for i := range ids {
			t := mitre.Lookup(ids[i])
			if i < len(names) && names[i] != "" {
				t.Name = names[i]
			}
			a.Techniques = append(a.Techniques, t)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const eventCols = "id, ts, ingested_at, category, source, host, user, src_ip, dst_ip, dst_port, bytes, action, outcome, fields, labels"

func scanEvents(rows driver.Rows) ([]event.Event, error) {
	var out []event.Event
	for rows.Next() {
		var e event.Event
		var cat string
		var port uint16
		var fields, labels map[string]string
		if err := rows.Scan(&e.ID, &e.Time, &e.Ingested, &cat, &e.Source, &e.Host, &e.User, &e.SrcIP, &e.DstIP, &port, &e.Bytes,
			&e.Action, &e.Outcome, &fields, &labels); err != nil {
			return nil, err
		}
		e.Category, e.DstPort, e.Fields, e.Labels = event.Category(cat), int(port), fields, labels
		out = append(out, e)
	}
	return out, rows.Err()
}

// EventsByID loads specific events (alert evidence).
func (c *ClickHouse) EventsByID(ctx context.Context, ids []string) ([]event.Event, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := c.conn.Query(ctx, "SELECT "+eventCols+" FROM events FINAL WHERE id IN ? ORDER BY ts", ids)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanEvents(rows)
}

// EventsAround loads an entity's events within +/- window of t.
func (c *ClickHouse) EventsAround(ctx context.Context, user, host string, t time.Time, window time.Duration, limit int) ([]event.Event, error) {
	if user == "" && host == "" {
		return nil, nil
	}
	rows, err := c.conn.Query(ctx, "SELECT "+eventCols+` FROM events FINAL
		WHERE ts BETWEEN ? AND ? AND ((? != '' AND user = ?) OR (? != '' AND host = ?))
		ORDER BY ts LIMIT ?`, t.Add(-window), t.Add(window), user, user, host, host, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanEvents(rows)
}

type Stats struct {
	Events        uint64            `json:"events"`
	EventsPerMin  []Point           `json:"events_per_minute"`
	AlertsByLevel map[string]uint64 `json:"alerts_by_level"`
	AlertsPerMin  []Point           `json:"alerts_per_minute"`
	Techniques    []TechniqueCount  `json:"techniques"`
	TopRules      []RuleCount       `json:"top_rules"`
	TopEntities   []RuleCount       `json:"top_entities"`
	LatencyP50    float64           `json:"detection_latency_p50_ms"`
	LatencyP95    float64           `json:"detection_latency_p95_ms"`
}

type Point struct {
	T time.Time `json:"t"`
	V uint64    `json:"v"`
}

type TechniqueCount struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
	Count   uint64   `json:"count"`
}

type RuleCount struct {
	Key   string `json:"key"`
	Title string `json:"title,omitempty"`
	Count uint64 `json:"count"`
}

func (c *ClickHouse) Stats(ctx context.Context, since time.Time) (*Stats, error) {
	s := &Stats{AlertsByLevel: map[string]uint64{}}
	if err := c.conn.QueryRow(ctx, "SELECT count() FROM events WHERE ts >= ?", since).Scan(&s.Events); err != nil {
		return nil, err
	}
	series := func(q string) ([]Point, error) {
		rows, err := c.conn.Query(ctx, q, since)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var out []Point
		for rows.Next() {
			var p Point
			if err := rows.Scan(&p.T, &p.V); err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		return out, rows.Err()
	}
	var err error
	if s.EventsPerMin, err = series("SELECT toStartOfMinute(ingested_at) t, count() FROM events WHERE ingested_at >= ? GROUP BY t ORDER BY t"); err != nil {
		return nil, err
	}
	if s.AlertsPerMin, err = series("SELECT toStartOfMinute(created_at) t, count() FROM alerts FINAL WHERE created_at >= ? GROUP BY t ORDER BY t"); err != nil {
		return nil, err
	}
	rows, err := c.conn.Query(ctx, "SELECT level, count() FROM alerts FINAL WHERE created_at >= ? GROUP BY level", since)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var l string
		var n uint64
		if err := rows.Scan(&l, &n); err != nil {
			return nil, err
		}
		s.AlertsByLevel[l] = n
	}
	_ = rows.Close()
	rows, err = c.conn.Query(ctx, `SELECT t, any(n), count() FROM alerts FINAL ARRAY JOIN techniques AS t, technique_names AS n
		WHERE created_at >= ? GROUP BY t ORDER BY count() DESC`, since)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var tc TechniqueCount
		if err := rows.Scan(&tc.ID, &tc.Name, &tc.Count); err != nil {
			return nil, err
		}
		tc.Tactics = mitre.Lookup(tc.ID).Tactics
		s.Techniques = append(s.Techniques, tc)
	}
	_ = rows.Close()
	for _, q := range []struct {
		sql string
		dst *[]RuleCount
	}{
		{"SELECT rule_id, any(title), count() c FROM alerts FINAL WHERE created_at >= ? GROUP BY rule_id ORDER BY c DESC LIMIT 10", &s.TopRules},
		{"SELECT entity, '', count() c FROM alerts FINAL WHERE created_at >= ? GROUP BY entity ORDER BY c DESC LIMIT 10", &s.TopEntities},
	} {
		rows, err := c.conn.Query(ctx, q.sql, since)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var rc RuleCount
			if err := rows.Scan(&rc.Key, &rc.Title, &rc.Count); err != nil {
				return nil, err
			}
			*q.dst = append(*q.dst, rc)
		}
		_ = rows.Close()
	}
	_ = c.conn.QueryRow(ctx, `SELECT quantile(0.5)(dateDiff('millisecond', ingested_at, created_at)),
		quantile(0.95)(dateDiff('millisecond', ingested_at, created_at)) FROM alerts FINAL WHERE created_at >= ?
		AND labels['replay'] = ''`, since).Scan(&s.LatencyP50, &s.LatencyP95)
	return s, nil
}

// CountDistinctEvents returns the number of distinct event ids, ignoring
// duplicates not yet merged.
func (c *ClickHouse) CountDistinctEvents(ctx context.Context, since time.Time) (uint64, error) {
	var n uint64
	err := c.conn.QueryRow(ctx, "SELECT uniqExact(id) FROM events WHERE ingested_at >= ?", since).Scan(&n)
	return n, err
}

// MissingEventIDs returns which of ids are not stored.
func (c *ClickHouse) MissingEventIDs(ctx context.Context, ids []string) ([]string, error) {
	present := map[string]bool{}
	// 5k ids per query keeps the statement under ClickHouse's default
	// 256 KiB max_query_size
	for i := 0; i < len(ids); i += 5_000 {
		chunk := ids[i:min(i+5_000, len(ids))]
		rows, err := c.conn.Query(ctx, "SELECT DISTINCT id FROM events WHERE id IN ?", chunk)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			present[id] = true
		}
		_ = rows.Close()
	}
	var missing []string
	for _, id := range ids {
		if !present[id] {
			missing = append(missing, id)
		}
	}
	return missing, nil
}

func (c *ClickHouse) SaveInvestigation(ctx context.Context, alertID, model, mode string, report any) error {
	b, _ := json.Marshal(report)
	return c.conn.Exec(ctx, "INSERT INTO investigations VALUES (?, ?, ?, ?, ?)", alertID, time.Now().UTC(), model, mode, string(b))
}

func (c *ClickHouse) Investigation(ctx context.Context, alertID string) (json.RawMessage, error) {
	var s string
	err := c.conn.QueryRow(ctx, "SELECT report FROM investigations FINAL WHERE alert_id = ?", alertID).Scan(&s)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(s), nil
}

func (c *ClickHouse) Ping(ctx context.Context) error { return c.conn.Ping(ctx) }

// AlertsSince returns every alert created since t (no limit); used by the
// benchmark and validation harness, not by the API.
func (c *ClickHouse) AlertsSince(ctx context.Context, t time.Time) ([]pipeline.Alert, error) {
	rows, err := c.conn.Query(ctx, "SELECT "+alertCols+" FROM alerts FINAL WHERE created_at >= ? ORDER BY created_at", t)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanAlerts(rows)
}
