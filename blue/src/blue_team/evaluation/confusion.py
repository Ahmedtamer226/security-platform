"""M06-05 labeled confusion matrix and sensitivity trade-off.

Unit of evaluation: one (entity, 5-minute) window, labeled from the generator's ground
truth (never from the API-02 tag). The test set uses scenarios the model never saw,
half of them with changed attack variants, plus benign-only days, at the natural
(unbalanced) ratio - that is what a SOC really faces.

Three detectors are scored on the same windows:

* ``rules``  - a window is positive if it holds evidence of a correlation-rule hit
* ``ml``     - positive if P(malicious) >= threshold
* ``hybrid`` - rules OR ml (what the service actually runs)

Outputs: TP, TN, FP, FN, precision, recall, F1, accuracy, false-positive rate, a
threshold sweep (false alarms vs sensitivity), per-attack recall, and two charts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from blue_team.detection.dataset import ALL_ATTACKS, scenario_events
from blue_team.detection.features import build_windows, label_windows
from blue_team.detection.ml import DetectorModel
from blue_team.detection.rules import run_rules
from blue_team.samples import generate_scenario

THRESHOLDS = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)


@dataclass
class Metrics:
    tp: int
    tn: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def accuracy(self) -> float:
        n = self.tp + self.tn + self.fp + self.fn
        return (self.tp + self.tn) / n if n else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0

    def as_dict(self) -> dict:
        return {"TP": self.tp, "TN": self.tn, "FP": self.fp, "FN": self.fn,
                "precision": round(self.precision, 4), "recall": round(self.recall, 4),
                "f1": round(self.f1, 4), "accuracy": round(self.accuracy, 4),
                "false_positive_rate": round(self.fpr, 5)}


def confusion(y_true: np.ndarray, y_pred: np.ndarray) -> Metrics:
    """Counted by hand (no library) so the oral defense can walk through it."""
    yt = np.asarray(y_true).astype(bool)
    yp = np.asarray(y_pred).astype(bool)
    return Metrics(tp=int((yt & yp).sum()), tn=int((~yt & ~yp).sum()),
                   fp=int((~yt & yp).sum()), fn=int((yt & ~yp).sum()))


@dataclass
class EvalData:
    y: np.ndarray
    proba: np.ndarray
    rule_pos: np.ndarray
    attack_of: list[str | None]
    variant_of: list[int]
    os_of: list[str]


def build_eval_data(model: DetectorModel, n_scenarios: int = 10, rule_config: dict | None = None) -> EvalData:
    ys, ps, rs, att, var, oss = [], [], [], [], [], []
    specs = [(1000 + s, s % 2, ALL_ATTACKS) for s in range(n_scenarios)] + [(1500 + s, 0, ("B1",)) for s in range(2)]
    for seed, variant, attacks in specs:
        sc = generate_scenario(seed, variant=variant, **({"attacks": attacks} if attacks is not None else {}))
        events = scenario_events(sc)
        windows = build_windows(events)
        y = label_windows(windows, sc.truth)
        proba = model.clf.predict_proba(np.vstack([w.vector for w in windows]))[:, 1]
        rule_ids = {e.event_id for h in run_rules(events, rule_config) for e in h.evidence}
        src = {e.event_id: e.source_type.value for e in events}
        for w, lab, p in zip(windows, y, proba, strict=True):
            ys.append(lab)
            ps.append(p)
            rs.append(any(i in rule_ids for i in w.event_ids))
            labels = [sc.truth.get(i) for i in w.event_ids if sc.truth.get(i)]
            att.append(labels[0] if labels else None)
            var.append(variant)
            kinds = {src[i] for i in w.event_ids}
            oss.append("windows" if "windows" in kinds else "linux" if any(k.startswith("linux") for k in kinds)
                       else "network")
    return EvalData(np.array(ys), np.array(ps), np.array(rs), att, var, oss)


def evaluate(model: DetectorModel, n_scenarios: int = 10, rule_config: dict | None = None) -> dict:
    d = build_eval_data(model, n_scenarios, rule_config)
    thr = model.threshold
    ml_pos = d.proba >= thr
    hybrid = ml_pos | d.rule_pos
    sweep = []
    for t in THRESHOLDS:
        m_ml = confusion(d.y, d.proba >= t)
        m_h = confusion(d.y, (d.proba >= t) | d.rule_pos)
        sweep.append({"threshold": t, "ml": m_ml.as_dict(), "hybrid": m_h.as_dict()})
    per_attack = {}
    for a in sorted({x for x in d.attack_of if x}):
        for v in (0, 1):
            idx = [i for i, (x, vv) in enumerate(zip(d.attack_of, d.variant_of, strict=True)) if x == a and vv == v]
            if idx:
                per_attack[f"{a}/variant{v}"] = {
                    "windows": len(idx),
                    "recall_rules": round(float(d.rule_pos[idx].mean()), 3),
                    "recall_ml": round(float(ml_pos[idx].mean()), 3),
                    "recall_hybrid": round(float(hybrid[idx].mean()), 3)}
    per_os = {o: confusion(d.y[[i for i, x in enumerate(d.os_of) if x == o]],
                           hybrid[[i for i, x in enumerate(d.os_of) if x == o]]).as_dict()
              for o in sorted(set(d.os_of))}
    return {
        "model": model.version, "threshold": thr, "test_windows": int(len(d.y)),
        "malicious_windows": int(d.y.sum()), "benign_windows": int((d.y == 0).sum()),
        "rules": confusion(d.y, d.rule_pos).as_dict(),
        "ml": confusion(d.y, ml_pos).as_dict(),
        "hybrid": confusion(d.y, hybrid).as_dict(),
        "threshold_sweep": sweep, "per_attack": per_attack, "per_os_hybrid": per_os,
    }


def write_report(result: dict, out_dir: Path) -> list[Path]:
    """Write JSON + Markdown + two PNG charts. Returns the written paths."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / "confusion_matrix.json", out_dir / "confusion_matrix.md",
             out_dir / "confusion_matrix.png", out_dir / "threshold_tradeoff.png"]
    paths[0].write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    h = result["hybrid"]
    lines = [f"# Blue detector evaluation ({result['model']}, threshold {result['threshold']})", "",
             f"Test windows: {result['test_windows']} ({result['malicious_windows']} malicious, "
             f"{result['benign_windows']} benign).", "",
             "| Detector | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy |",
             "|---|---|---|---|---|---|---|---|---|"]
    for name in ("rules", "ml", "hybrid"):
        m = result[name]
        lines.append(f"| {name} | {m['TP']} | {m['TN']} | {m['FP']} | {m['FN']} | {m['precision']:.3f} | "
                     f"{m['recall']:.3f} | {m['f1']:.3f} | {m['accuracy']:.4f} |")
    lines += ["", "## Threshold sweep (ML alone vs hybrid)", "",
              "| Threshold | ML FP | ML FN | ML recall | Hybrid FP | Hybrid FN | Hybrid F1 |", "|---|---|---|---|---|---|---|"]
    for row in result["threshold_sweep"]:
        lines.append(f"| {row['threshold']} | {row['ml']['FP']} | {row['ml']['FN']} | {row['ml']['recall']:.3f} | "
                     f"{row['hybrid']['FP']} | {row['hybrid']['FN']} | {row['hybrid']['f1']:.3f} |")
    lines += ["", "## Recall per attack and variant", "", "| Attack | Windows | Rules | ML | Hybrid |", "|---|---|---|---|---|"]
    for k, v in result["per_attack"].items():
        lines.append(f"| {k} | {v['windows']} | {v['recall_rules']} | {v['recall_ml']} | {v['recall_hybrid']} |")
    paths[1].write_text("\n".join(lines) + "\n", encoding="utf-8")

    fig, ax = plt.subplots(figsize=(4.2, 3.6), dpi=150)
    mat = np.array([[h["TN"], h["FP"]], [h["FN"], h["TP"]]])
    ax.imshow(mat, cmap="Blues")
    for (i, j), v in np.ndenumerate(mat):
        ax.text(j, i, str(v), ha="center", va="center", fontsize=13,
                color="white" if v > mat.max() / 2 else "black")
    ax.set_xticks([0, 1], ["Predicted benign", "Predicted malicious"], fontsize=8)
    ax.set_yticks([0, 1], ["Actually benign", "Actually malicious"], fontsize=8)
    ax.set_title(f"Hybrid detector (threshold {result['threshold']})", fontsize=9)
    fig.tight_layout()
    fig.savefig(paths[2])
    plt.close(fig)

    fig, ax1 = plt.subplots(figsize=(5.6, 3.4), dpi=150)
    ts = [r["threshold"] for r in result["threshold_sweep"]]
    ax1.plot(ts, [r["ml"]["recall"] for r in result["threshold_sweep"]], "o-", label="ML recall (sensitivity)")
    ax1.plot(ts, [r["ml"]["precision"] for r in result["threshold_sweep"]], "s-", label="ML precision")
    ax1.plot(ts, [r["hybrid"]["f1"] for r in result["threshold_sweep"]], "^-", label="Hybrid F1")
    ax1.axvline(result["threshold"], color="grey", ls="--", lw=1)
    ax1.set_xlabel("ML threshold")
    ax1.set_ylim(0, 1.05)
    ax2 = ax1.twinx()
    ax2.bar(ts, [r["ml"]["FP"] for r in result["threshold_sweep"]], width=0.04, alpha=0.25, color="red",
            label="ML false alarms")
    ax2.set_ylabel("false alarms (count)")
    h1, l1 = ax1.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax1.legend(h1 + h2, l1 + l2, fontsize=7, loc="center left")
    ax1.set_title("False alarms vs sensitivity", fontsize=9)
    fig.tight_layout()
    fig.savefig(paths[3])
    plt.close(fig)
    return paths
