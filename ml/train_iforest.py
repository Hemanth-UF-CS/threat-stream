"""Train the flow Isolation Forest and export it for the Go scorer.

Input: ml/data/benign_flows.csv from `go run ./cmd/features` (benign traffic
only, generator seed different from the benchmark seed).

Output:
  ml/models/iforest.json            trees + threshold, read by services/internal/anomaly
  services/internal/anomaly/testdata/iforest_parity.json
                                    sample vectors and sklearn scores; the Go
                                    test asserts it reproduces them

Envelope: trees cannot extrapolate. A flow far outside the training range is
isolated at roughly the same depth as the most extreme benign flow, so its
score saturates (measured: a 2.4 GB upload scored like a 99.9th-percentile
benign flow for max_samples 256-4096). The exporter therefore also writes
each feature's training min/max; the Go scorer treats values more than
`margin` x range outside that envelope as maximally anomalous.

Threshold: the 99.99th percentile of benign training scores, i.e. about one
benign flow in 10,000 is flagged before alert suppression. It is set on
training data only; attack scenarios are never used to tune it.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

ROOT = Path(__file__).resolve().parents[1]


def export_tree(est, features) -> dict:
    t = est.tree_
    return {
        "feature": t.feature.tolist(),
        "threshold": [float(x) for x in t.threshold],
        "left": t.children_left.tolist(),
        "right": t.children_right.tolist(),
        "n_samples": t.n_node_samples.tolist(),
        "features_map": [int(f) for f in features],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "ml/data/benign_flows.csv"))
    ap.add_argument("--out", default=str(ROOT / "ml/models/iforest.json"))
    ap.add_argument("--trees", type=int, default=100)
    ap.add_argument("--max-samples", type=int, default=256)
    ap.add_argument("--quantile", type=float, default=0.9999)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    with open(args.data) as f:
        names = f.readline().strip().split(",")
    X = np.loadtxt(args.data, delimiter=",", skiprows=1)
    forest = IsolationForest(n_estimators=args.trees, max_samples=args.max_samples, random_state=args.seed).fit(X)
    scores = -forest.score_samples(X)  # higher = more anomalous, same as the Go scorer
    threshold = float(np.quantile(scores, args.quantile))

    lo, hi = X.min(axis=0), X.max(axis=0)
    model = {
        "n_features": X.shape[1],
        "envelope": {"min": lo.tolist(), "max": hi.tolist(), "margin": 0.25},
        "max_samples": int(forest.max_samples_),
        "threshold": threshold,
        "trees": [export_tree(e, f) for e, f in zip(forest.estimators_, forest.estimators_features_, strict=True)],
        "meta": {"feature_names": names, "train_rows": int(X.shape[0]), "quantile": args.quantile,
                 "sklearn_trees": args.trees, "seed": args.seed,
                 "benign_score_p50": float(np.median(scores)), "benign_score_max": float(scores.max())},
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(model))

    rng = np.random.default_rng(0)
    idx = rng.choice(len(X), 200, replace=False)
    probes = np.vstack([X[idx],
                        [[np.log1p(2.4e9), np.log1p(4096), np.log1p(1.8e6), np.log1p(2.4e9) - np.log1p(4096), 1, 1]]])
    parity = {"inputs": probes.tolist(), "scores": (-forest.score_samples(probes)).tolist()}
    pdir = ROOT / "services/internal/anomaly/testdata"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "iforest_parity.json").write_text(json.dumps(parity))
    print(json.dumps({"rows": X.shape[0], "threshold": round(threshold, 4),
                      "benign_p50": round(float(np.median(scores)), 4), "exfil_probe": round(parity["scores"][-1], 4)}))


if __name__ == "__main__":
    main()
