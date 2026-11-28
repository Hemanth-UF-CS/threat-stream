// Command features writes Isolation Forest training data: the flow feature
// vectors (anomaly.Features) of benign, external network events from the
// generator. Python trains on this CSV, so the feature definition lives in
// exactly one place.
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/anomaly"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/gen"
)

func main() {
	out := flag.String("out", "../ml/data/benign_flows.csv", "output CSV")
	n := flag.Int("events", 400_000, "benign events to generate (about a third are flows)")
	seed := flag.Int64("seed", 101, "generator seed (use a different seed from benchmarks)")
	flag.Parse()

	org := gen.NewOrg(*seed, 200, 100, time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC))
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	w := csv.NewWriter(f)
	_ = w.Write(anomaly.FeatureNames)
	rows := 0
	for _, e := range org.Stream(*n, 72*time.Hour) {
		if e.Category != event.Network || strings.HasPrefix(e.DstIP, "10.") {
			continue
		}
		x := anomaly.Features(&e)
		rec := make([]string, len(x))
		for i, v := range x {
			rec[i] = fmt.Sprintf("%.6f", v)
		}
		_ = w.Write(rec)
		rows++
	}
	w.Flush()
	if err := f.Close(); err != nil || w.Error() != nil {
		fmt.Fprintln(os.Stderr, err, w.Error())
		os.Exit(1)
	}
	fmt.Printf("wrote %d rows to %s\n", rows, *out)
}
