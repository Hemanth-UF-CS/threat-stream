// Package gen generates synthetic security telemetry: benign background
// activity for a small organisation plus labelled attack scenarios.
//
// Everything is deterministic for a given seed. Addresses come from
// documentation ranges (RFC 5737 TEST-NETs for "external", 10/8 for
// internal) and domains use example.* names, so generated data can never
// point at a real system.
package gen

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
)

type user struct {
	name      string
	homeIP    string
	country   string
	lat, lon  float64
	startHour int // usual working hours [startHour, startHour+9)
	host      string
}

type Org struct {
	rng   *rand.Rand
	users []user
	hosts []string
	start time.Time
}

var cities = []struct {
	country  string
	lat, lon float64
}{
	{"US", 37.77, -122.42}, {"US", 40.71, -74.0}, {"US", 29.65, -82.32}, {"GB", 51.5, -0.12}, {"DE", 52.52, 13.4},
	{"IN", 17.38, 78.48}, {"CA", 43.65, -79.38},
}

// NewOrg builds a deterministic organisation of nUsers users and nHosts hosts.
func NewOrg(seed int64, nUsers, nHosts int, start time.Time) *Org {
	r := rand.New(rand.NewSource(seed))
	o := &Org{rng: r, start: start.UTC()}
	for i := 0; i < nHosts; i++ {
		o.hosts = append(o.hosts, fmt.Sprintf("ws-%03d", i))
	}
	for i := 0; i < nUsers; i++ {
		c := cities[r.Intn(len(cities))]
		o.users = append(o.users, user{
			name:      fmt.Sprintf("user%03d", i),
			homeIP:    fmt.Sprintf("10.%d.%d.%d", 1+i/250, (i/10)%250, 10+i%200),
			country:   c.country,
			lat:       c.lat,
			lon:       c.lon,
			startHour: 7 + r.Intn(4),
			host:      o.hosts[i%nHosts],
		})
	}
	return o
}

func ext(r *rand.Rand) string {
	nets := []string{"192.0.2.", "198.51.100.", "203.0.113."}
	return nets[r.Intn(3)] + fmt.Sprint(1+r.Intn(250))
}

func (o *Org) workTime(u user, day time.Time) time.Time {
	h := u.startHour + o.rng.Intn(9)
	return day.Add(time.Duration(h)*time.Hour + time.Duration(o.rng.Intn(3600))*time.Second)
}

// Benign returns one background event at time t.
func (o *Org) Benign(t time.Time) event.Event {
	r := o.rng
	u := o.users[r.Intn(len(o.users))]
	p := r.Float64()
	if p < 0.22 {
		// People log in during their own working hours; pick someone who is
		// at work now, or emit non-auth background if nobody is.
		if w, ok := o.atWork(t); ok {
			u = w
		} else {
			p = 0.22 + r.Float64()*0.78
		}
	}
	switch {
	case p < 0.22: // authentication
		outcome := "success"
		if r.Float64() < 0.03 {
			outcome = "failure" // typo
		}
		return event.Event{Time: t, Category: event.Auth, Source: "okta", User: u.name, SrcIP: u.homeIP, Host: u.host,
			Action: "login", Outcome: outcome,
			Fields: event.Fields{"geo.country": u.country, "geo.lat": f64(u.lat), "geo.lon": f64(u.lon), "auth.method": "sso"}}
	case p < 0.55: // network flow
		dst, port := ext(r), 443
		if r.Float64() < 0.4 {
			dst, port = fmt.Sprintf("10.0.0.%d", 5+r.Intn(20)), []int{443, 5432, 6379, 8080, 53}[r.Intn(5)]
		}
		out := int64(math.Exp(r.NormFloat64()*1.0 + 9)) // ~8 KB median, long tail
		in := out * int64(2+r.Intn(20))
		return event.Event{Time: t, Category: event.Network, Source: "zeek", Host: u.host, User: u.name, SrcIP: u.homeIP,
			DstIP: dst, DstPort: port, Bytes: out, Action: "connect", Outcome: "success",
			Fields: event.Fields{"bytes_in": fmt.Sprint(in), "duration_ms": fmt.Sprint(20 + r.Intn(4000)), "proto": "tcp"}}
	case p < 0.72: // dns
		names := []string{"mail.example.com", "api.example.net", "cdn.example.org", "docs.example.com", "intranet.example.local"}
		return event.Event{Time: t, Category: event.DNS, Source: "zeek", Host: u.host, User: u.name, SrcIP: u.homeIP,
			Action: "query", Fields: event.Fields{"query": names[r.Intn(len(names))], "qtype": "A"}}
	case p < 0.92: // process
		procs := []struct{ img, cl string }{
			{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `chrome.exe --type=renderer`},
			{`C:\Program Files\Microsoft Office\OUTLOOK.EXE`, `OUTLOOK.EXE`},
			{`C:\Users\u\AppData\Local\Programs\Microsoft VS Code\Code.exe`, `Code.exe --folder-uri .`},
			{`C:\Windows\System32\cmd.exe`, `cmd.exe /c dir`},
			{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe Get-ChildItem`},
			{`C:\Windows\System32\certutil.exe`, `certutil.exe -hashfile report.pdf SHA256`},
			{`C:\Windows\System32\net.exe`, `net.exe use Z: \\fileserver\share`},
		}
		pr := procs[r.Intn(len(procs))]
		return event.Event{Time: t, Category: event.Process, Source: "sysmon", Host: u.host, User: u.name, Action: "process_start",
			Fields: event.Fields{"EventID": "1", "Image": pr.img, "CommandLine": pr.cl, "ParentImage": `C:\Windows\explorer.exe`}}
	default: // cloud control plane
		calls := []struct{ src, name string }{{"ec2.amazonaws.com", "DescribeInstances"}, {"s3.amazonaws.com", "GetObject"},
			{"iam.amazonaws.com", "ListRoles"}, {"sts.amazonaws.com", "AssumeRole"}, {"cloudtrail.amazonaws.com", "LookupEvents"}}
		c := calls[r.Intn(len(calls))]
		return event.Event{Time: t, Category: event.Cloud, Source: "cloudtrail", User: u.name, SrcIP: ext(r), Action: "api_call",
			Fields: event.Fields{"eventSource": c.src, "eventName": c.name, "awsRegion": "us-east-1"}}
	}
}

func (o *Org) atWork(t time.Time) (user, bool) {
	h := t.UTC().Hour()
	for tries := 0; tries < 8; tries++ {
		u := o.users[o.rng.Intn(len(o.users))]
		if h >= u.startHour && h < u.startHour+9 {
			return u, true
		}
	}
	return user{}, false
}

// History produces a few days of successful logins per user so the
// statistical baselines have something to learn before scenarios run.
func (o *Org) History(days int) []event.Event {
	var out []event.Event
	for d := days; d >= 1; d-- {
		day := o.start.Add(-time.Duration(d) * 24 * time.Hour).Truncate(24 * time.Hour)
		for _, u := range o.users {
			for k := 0; k < 3; k++ {
				out = append(out, event.Event{Time: o.workTime(u, day), Category: event.Auth, Source: "okta", User: u.name,
					SrcIP: u.homeIP, Host: u.host, Action: "login", Outcome: "success",
					Fields: event.Fields{"geo.country": u.country, "geo.lat": f64(u.lat), "geo.lon": f64(u.lon), "auth.method": "sso"},
					Labels: map[string]string{"replay": "history"}})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

func f64(v float64) string { return fmt.Sprintf("%.4f", v) }

// Stream returns n benign events spread uniformly over d starting at Org
// start, sorted by time.
func (o *Org) Stream(n int, d time.Duration) []event.Event {
	out := make([]event.Event, n)
	step := d / time.Duration(max(n, 1))
	for i := range out {
		out[i] = o.Benign(o.start.Add(time.Duration(i) * step))
	}
	return out
}

// Users exposes user names (for tests and scenario wiring).
func (o *Org) Users() []string {
	out := make([]string, len(o.users))
	for i, u := range o.users {
		out[i] = u.name
	}
	return out
}
