// Package event defines the normalised security event that flows through
// ThreatStream, and validation for events arriving from the outside.
//
// Core fields are typed (time, host, user, addresses) so the pipeline can
// key partitions, windows and baselines on them. Everything else, including
// the original source fields, lives in Fields so that Sigma rules written
// against raw log fields (EventID, Image, CommandLine, eventName...) can be
// evaluated without a lossy mapping step.
package event

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type Category string

const (
	Auth     Category = "authentication"
	Network  Category = "network"
	Process  Category = "process"
	File     Category = "file"
	Cloud    Category = "cloud"
	DNS      Category = "dns"
	Registry Category = "registry"
)

var categories = map[Category]bool{Auth: true, Network: true, Process: true, File: true, Cloud: true, DNS: true, Registry: true}

type Event struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"ts"`
	Ingested time.Time `json:"ingested_at"`
	Category Category  `json:"category"`
	Source   string    `json:"source"` // product: sysmon, linux-auth, cloudtrail, zeek, ...
	Host     string    `json:"host,omitempty"`
	User     string    `json:"user,omitempty"`
	SrcIP    string    `json:"src_ip,omitempty"`
	DstIP    string    `json:"dst_ip,omitempty"`
	DstPort  int       `json:"dst_port,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"`
	Action   string    `json:"action,omitempty"`  // login, connect, process_start, ...
	Outcome  string    `json:"outcome,omitempty"` // success, failure
	Fields   Fields    `json:"fields,omitempty"`
	// Labels carry ground truth from generators and replayed datasets. The
	// pipeline never reads them; validation harnesses do.
	Labels map[string]string `json:"labels,omitempty"`
}

// Fields holds source-native key/values as strings.
type Fields map[string]string

// Get looks up a field for rule evaluation: native fields first, then the
// normalised core fields under their ECS-style names.
func (e *Event) Get(name string) (string, bool) {
	if v, ok := e.Fields[name]; ok {
		return v, true
	}
	switch name {
	case "host", "host.name", "Computer", "ComputerName":
		return e.Host, e.Host != ""
	case "user", "user.name", "User", "TargetUserName", "SubjectUserName":
		return e.User, e.User != ""
	case "src_ip", "source.ip", "IpAddress", "SourceIp", "sourceIPAddress":
		return e.SrcIP, e.SrcIP != ""
	case "dst_ip", "destination.ip", "DestinationIp":
		return e.DstIP, e.DstIP != ""
	case "dst_port", "destination.port", "DestinationPort":
		return fmt.Sprint(e.DstPort), e.DstPort != 0
	case "bytes", "network.bytes":
		return fmt.Sprint(e.Bytes), e.Bytes != 0
	case "action", "event.action":
		return e.Action, e.Action != ""
	case "outcome", "event.outcome":
		return e.Outcome, e.Outcome != ""
	case "category", "event.category":
		return string(e.Category), true
	case "source", "event.module":
		return e.Source, e.Source != ""
	}
	return "", false
}

// EntityKey is the Kafka partition key. Events about the same user (or, if
// none, the same host or source address) land on one partition, so the
// worker that owns it sees that entity's events in order.
func (e *Event) EntityKey() string {
	switch {
	case e.User != "":
		return "u:" + strings.ToLower(e.User)
	case e.Host != "":
		return "h:" + strings.ToLower(e.Host)
	case e.SrcIP != "":
		return "ip:" + e.SrcIP
	}
	return "none"
}

// ComputeID derives a deterministic id from content, so the same event sent
// twice (client retry, replay) dedupes to one row everywhere downstream.
func (e *Event) ComputeID() string {
	h := sha256.New()
	write := func(s string) { h.Write([]byte(s)); h.Write([]byte{0}) }
	write(e.Time.UTC().Format(time.RFC3339Nano))
	write(string(e.Category))
	write(e.Source)
	write(e.Host)
	write(e.User)
	write(e.SrcIP)
	write(e.DstIP)
	write(fmt.Sprint(e.DstPort))
	write(fmt.Sprint(e.Bytes))
	write(e.Action)
	write(e.Outcome)
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		write(k)
		write(e.Fields[k])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

const (
	MaxFields     = 128
	MaxFieldBytes = 8 << 10
	maxClockSkew  = 15 * time.Minute
	maxAge        = 30 * 24 * time.Hour
)

var ErrInvalid = errors.New("invalid event")

// Normalize validates an incoming event in place: required fields, size
// limits, IP syntax, timestamps within a sane range, lower-cased enums.
// It assigns ID if empty and stamps Ingested.
func (e *Event) Normalize(now time.Time) error {
	if !categories[e.Category] {
		return fmt.Errorf("%w: unknown category %q", ErrInvalid, e.Category)
	}
	if e.Source == "" {
		return fmt.Errorf("%w: source is required", ErrInvalid)
	}
	if e.Time.IsZero() {
		return fmt.Errorf("%w: ts is required", ErrInvalid)
	}
	if e.Time.After(now.Add(maxClockSkew)) {
		return fmt.Errorf("%w: ts is in the future", ErrInvalid)
	}
	if e.Time.Before(now.Add(-maxAge)) && e.Labels["replay"] == "" {
		return fmt.Errorf("%w: ts older than %s (set labels.replay for historical data)", ErrInvalid, maxAge)
	}
	for _, ip := range []*string{&e.SrcIP, &e.DstIP} {
		if *ip == "" {
			continue
		}
		a, err := netip.ParseAddr(*ip)
		if err != nil {
			return fmt.Errorf("%w: bad ip %q", ErrInvalid, *ip)
		}
		*ip = a.Unmap().String()
	}
	if e.DstPort < 0 || e.DstPort > 65535 || e.Bytes < 0 {
		return fmt.Errorf("%w: port or byte count out of range", ErrInvalid)
	}
	if len(e.Fields) > MaxFields {
		return fmt.Errorf("%w: more than %d fields", ErrInvalid, MaxFields)
	}
	for k, v := range e.Fields {
		if len(k)+len(v) > MaxFieldBytes {
			return fmt.Errorf("%w: field %q too large", ErrInvalid, k)
		}
	}
	e.Action = strings.ToLower(e.Action)
	e.Outcome = strings.ToLower(e.Outcome)
	e.Time = e.Time.UTC()
	if e.ID == "" {
		e.ID = e.ComputeID()
	}
	e.Ingested = now.UTC()
	return nil
}

func (e *Event) Marshal() []byte {
	b, _ := json.Marshal(e)
	return b
}

func Unmarshal(b []byte) (*Event, error) {
	var e Event
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}
