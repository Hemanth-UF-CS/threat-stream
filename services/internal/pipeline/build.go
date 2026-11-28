package pipeline

import (
	"fmt"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/anomaly"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/correlate"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/sigma"
)

// Options assembles a Processor from rules, a forest model and state stores.
type Options struct {
	RulesDir       string
	ForestPath     string // optional
	Correlation    correlate.Store
	AnomalyState   anomaly.State
	SuppressWindow time.Duration
}

func Build(o Options) (*Processor, error) {
	rules, err := sigma.LoadDir(o.RulesDir)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	eng, err := sigma.NewEngine(rules)
	if err != nil {
		return nil, err
	}
	var forest *anomaly.IsolationForest
	if o.ForestPath != "" {
		if forest, err = anomaly.LoadIsolationForest(o.ForestPath); err != nil {
			return nil, err
		}
	}
	if o.SuppressWindow == 0 {
		o.SuppressWindow = 10 * time.Minute
	}
	sup, _ := o.Correlation.(Suppressor)
	return &Processor{
		Engine:         eng,
		Correlator:     correlate.New(o.Correlation, eng),
		Anomaly:        anomaly.NewDetectors(o.AnomalyState, forest),
		Suppress:       sup,
		SuppressWindow: o.SuppressWindow,
	}, nil
}
