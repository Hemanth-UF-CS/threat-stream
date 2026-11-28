// Package anomaly holds the statistical and ML detectors that do not fit a
// rule: impossible travel, per-user login-hour baselines, per-host egress
// baselines, and an Isolation Forest over network flow features.
package anomaly

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
)

// IsolationForest scores feature vectors with trees trained by scikit-learn
// (ml/train_iforest.py) and exported to JSON. Scoring in Go keeps the hot
// path in-process: no model server, no network hop per event.
type IsolationForest struct {
	NFeatures  int       `json:"n_features"`
	MaxSamples int       `json:"max_samples"`
	Threshold  float64   `json:"threshold"`
	Trees      []tree    `json:"trees"`
	Envelope   *envelope `json:"envelope,omitempty"`
	Meta       any       `json:"meta,omitempty"`
	cMax       float64
}

// envelope is the per-feature training range. Tree ensembles cannot
// extrapolate, so points far outside it would otherwise score no higher than
// the most extreme benign point.
type envelope struct {
	Min    []float64 `json:"min"`
	Max    []float64 `json:"max"`
	Margin float64   `json:"margin"`
}

// outside returns the index of the first feature beyond the envelope plus
// margin x range, or -1.
func (e *envelope) outside(x []float64) int {
	if e == nil {
		return -1
	}
	for i := range x {
		if i >= len(e.Min) {
			break
		}
		pad := e.Margin * (e.Max[i] - e.Min[i])
		if x[i] > e.Max[i]+pad || x[i] < e.Min[i]-pad {
			return i
		}
	}
	return -1
}

type tree struct {
	Feature   []int     `json:"feature"`   // -2 at leaves
	Threshold []float64 `json:"threshold"` // split value
	Left      []int     `json:"left"`
	Right     []int     `json:"right"`
	NSamples  []int     `json:"n_samples"`
	// FeatureMap maps the tree's feature index to the input column
	// (sklearn estimators_features_).
	FeatureMap []int `json:"features_map"`
}

func LoadIsolationForest(path string) (*IsolationForest, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied model path
	if err != nil {
		return nil, err
	}
	var f IsolationForest
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if len(f.Trees) == 0 || f.NFeatures != len(Features(&event.Event{})) {
		return nil, fmt.Errorf("iforest: model has %d trees and %d features; code expects %d features",
			len(f.Trees), f.NFeatures, len(Features(&event.Event{})))
	}
	for i, t := range f.Trees {
		n := len(t.Feature)
		if len(t.Threshold) != n || len(t.Left) != n || len(t.Right) != n || len(t.NSamples) != n {
			return nil, fmt.Errorf("iforest: tree %d arrays disagree in length", i)
		}
	}
	f.cMax = avgPathLength(float64(f.MaxSamples))
	return &f, nil
}

// avgPathLength is c(n), the average path length of an unsuccessful BST
// search, used to normalise depths (Liu et al. 2008). Matches sklearn's
// _average_path_length.
func avgPathLength(n float64) float64 {
	switch {
	case n <= 1:
		return 0
	case n <= 2:
		return 1
	}
	return 2*(math.Log(n-1)+0.5772156649015329) - 2*(n-1)/n
}

// Score returns the anomaly score in (0, 1], higher is more anomalous: 1.0 for
// points outside the training envelope, otherwise the forest score.
func (f *IsolationForest) Score(x []float64) float64 {
	if f.Envelope.outside(x) >= 0 {
		return 1
	}
	return f.ForestScore(x)
}

// OutsideEnvelope reports which feature (by name) left the training range,
// or "".
func (f *IsolationForest) OutsideEnvelope(x []float64) string {
	if i := f.Envelope.outside(x); i >= 0 && i < len(FeatureNames) {
		return FeatureNames[i]
	}
	return ""
}

// ForestScore is the raw Isolation Forest score; it equals
// -sklearn.IsolationForest.score_samples(x).
func (f *IsolationForest) ForestScore(x []float64) float64 {
	if len(x) != f.NFeatures {
		return 0
	}
	total := 0.0
	for i := range f.Trees {
		t := &f.Trees[i]
		node, depth := 0, 0.0
		for t.Feature[node] >= 0 {
			col := t.Feature[node]
			if len(t.FeatureMap) > 0 {
				col = t.FeatureMap[col]
			}
			if x[col] <= t.Threshold[node] {
				node = t.Left[node]
			} else {
				node = t.Right[node]
			}
			depth++
		}
		total += depth + avgPathLength(float64(t.NSamples[node]))
	}
	mean := total / float64(len(f.Trees))
	return math.Pow(2, -mean/f.cMax)
}

// Features extracts the flow feature vector. The Python trainer reads the
// same columns from the CSV that cmd/features writes, so this function is
// the single definition of the feature space.
func Features(e *event.Event) []float64 {
	in, _ := strconv.ParseFloat(e.Fields["bytes_in"], 64)
	dur, _ := strconv.ParseFloat(e.Fields["duration_ms"], 64)
	out := float64(e.Bytes)
	lo, li := math.Log1p(out), math.Log1p(in)
	external := 0.0
	if e.DstIP != "" && !isInternal(e.DstIP) {
		external = 1
	}
	portClass := 0.0
	switch {
	case e.DstPort >= 49152:
		portClass = 2
	case e.DstPort >= 1024:
		portClass = 1
	}
	return []float64{lo, li, math.Log1p(dur), lo - li, external, portClass}
}

// FeatureNames documents the columns in order.
var FeatureNames = []string{"log_bytes_out", "log_bytes_in", "log_duration_ms", "log_out_in_ratio", "external", "port_class"}

var ErrNoModel = errors.New("iforest model not loaded")
