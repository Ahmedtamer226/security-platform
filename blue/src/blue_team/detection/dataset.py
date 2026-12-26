"""Labeled datasets for training (balanced) and testing (mixed-OS, natural ratio).

Both are built the same way the live system works: generate synthetic logs ->
normalize -> window -> features. Labels come from the generator's ground truth, so
no human labeling and no leakage from the API-02 tag.

* train: seeds 1..N, attack variant 0, benign windows down-sampled to the number of
  malicious ones (SRS M06-02: "balanced benign/malicious dataset")
* test:  different seeds (1000+), half of them variant 1 (low-and-slow spray, AES-
  looking Kerberoast with 0x18, shorter DNS labels, URL-encoded payloads), plus
  benign-only scenarios, kept at the natural ratio
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from blue_team.detection.features import Window, build_windows, label_windows
from blue_team.normalizer import DEFAULT_LAYOUT, IngestReport, normalize_lines
from blue_team.samples import Scenario, generate_scenario

ALL_ATTACKS = ("A1", "A2", "A3", "A4", "A5", "A6", "A7", "B1")  # B1 is benign maintenance


@dataclass
class Dataset:
    X: np.ndarray
    y: np.ndarray
    windows: list[Window]
    scenario_of: list[int]

    @property
    def positives(self) -> int:
        return int(self.y.sum())


def scenario_events(sc: Scenario):
    report = IngestReport()
    events = []
    for name, lines in sc.lines.items():
        events.extend(normalize_lines(DEFAULT_LAYOUT[name], lines, report, year=sc.start.year))
    events.sort(key=lambda e: (e.timestamp_utc, e.event_id))
    return events


def _collect(specs: list[tuple[int, int, tuple[str, ...] | None]]) -> Dataset:
    xs, ys, ws, sid = [], [], [], []
    for seed, variant, attacks in specs:
        kw = {"attacks": attacks} if attacks is not None else {}
        sc = generate_scenario(seed, variant=variant, **kw)
        wins = build_windows(scenario_events(sc))
        labels = label_windows(wins, sc.truth)
        for w, lab in zip(wins, labels, strict=True):
            xs.append(w.vector)
            ys.append(lab)
            ws.append(w)
            sid.append(seed)
    return Dataset(np.vstack(xs), np.array(ys), ws, sid)


def training_set(n_scenarios: int = 24, seed: int = 42) -> Dataset:
    specs = [(s, 0, ALL_ATTACKS) for s in range(1, n_scenarios + 1)]
    specs += [(500 + s, 0, ("B1",)) for s in range(4)]  # benign-only days
    full = _collect(specs)
    rng = np.random.default_rng(seed)
    pos = np.flatnonzero(full.y == 1)
    neg = np.flatnonzero(full.y == 0)
    neg = rng.choice(neg, size=min(len(neg), len(pos)), replace=False)
    idx = np.sort(np.concatenate([pos, neg]))
    return Dataset(full.X[idx], full.y[idx], [full.windows[i] for i in idx], [full.scenario_of[i] for i in idx])


def validation_set(n_scenarios: int = 10) -> Dataset:
    """For choosing model settings and thresholds: built like the test set, other seeds."""
    specs = [(2000 + s, s % 2, ALL_ATTACKS) for s in range(n_scenarios)]
    specs += [(2500 + s, 0, ("B1",)) for s in range(2)]
    return _collect(specs)


def test_set(n_scenarios: int = 10) -> Dataset:
    specs = [(1000 + s, s % 2, ALL_ATTACKS) for s in range(n_scenarios)]
    specs += [(1500 + s, 0, ("B1",)) for s in range(2)]
    return _collect(specs)
