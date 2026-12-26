"""M06-02 behavioural ML detector + E02 concept-drift guard.

* **Classifier:** Random Forest (150 trees, depth 6, balanced classes, seed 42).
  Chosen because it is accurate on small tabular data, needs no feature scaling, and
  has exact tree-SHAP explanations (ADR-007).
* **Drift guard (E02 stretch):** an Isolation Forest trained on the same windows
  scores how *unfamiliar* a window looks. If the window is unfamiliar, or the
  classifier is unsure (probability inside the uncertainty band), the alert is marked
  ``low_confidence`` and SOAR will never auto-contain it: it is escalated to a human.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from blue_team.detection.features import FEATURES

MODEL_VERSION = "blue-rf-1.2"


@dataclass
class MLVerdict:
    score: float           # P(malicious), 0..1
    is_alert: bool         # score >= threshold
    novelty: float         # higher = more unfamiliar than anything seen in training
    novel: bool
    low_confidence: bool   # uncertain band or novel -> escalate, never auto-contain


@dataclass
class DetectorModel:
    clf: RandomForestClassifier
    novelty_model: IsolationForest
    novelty_cutoff: float
    background: np.ndarray  # small balanced sample used by SHAP as the "average" window
    threshold: float = 0.5
    uncertain_band: tuple[float, float] = (0.35, 0.65)
    version: str = MODEL_VERSION
    features: tuple[str, ...] = FEATURES

    def predict(self, X: np.ndarray) -> list[MLVerdict]:
        X = np.atleast_2d(X)
        proba = self.clf.predict_proba(X)[:, 1]
        # IsolationForest.score_samples: lower = more abnormal. We flip the sign.
        nov = -self.novelty_model.score_samples(X)
        out = []
        lo, hi = self.uncertain_band
        for p, n in zip(proba, nov, strict=True):
            novel = bool(n > self.novelty_cutoff)
            is_alert = bool(p >= self.threshold)
            # Low confidence = an alert that is only just over the threshold, or a window
            # that looks unlike anything in training and is at least mildly suspicious.
            # A very confident score (>= 0.9) is trusted even if the window is unusual.
            low = bool((is_alert and p < hi) or (novel and lo <= p < 0.9))
            out.append(MLVerdict(float(p), is_alert, float(n), novel, low))
        return out

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: Path) -> DetectorModel:
        model = joblib.load(path)
        if not isinstance(model, DetectorModel) or tuple(model.features) != FEATURES or model.version != MODEL_VERSION:
            raise ValueError("model file does not match the current feature list; retrain it")
        return model


def train(X: np.ndarray, y: np.ndarray, *, threshold: float = 0.5, seed: int = 42) -> DetectorModel:
    if len(set(y.tolist())) < 2:
        raise ValueError("training data needs both benign and malicious windows")
    # Chosen on the validation set (dataset.validation_set), never on the test set. Half the
    # features per split lets the lateral-movement graph features reach more splits.
    clf = RandomForestClassifier(n_estimators=150, max_depth=10, max_features=0.5, class_weight="balanced",
                                 min_samples_leaf=1, random_state=seed, n_jobs=1)
    clf.fit(X, y)
    iso = IsolationForest(n_estimators=200, random_state=seed, contamination="auto").fit(X)
    train_nov = -iso.score_samples(X)
    cutoff = float(np.quantile(train_nov, 0.99))
    rng = np.random.default_rng(seed)
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    k = min(20, len(pos), len(neg))
    bg_idx = np.concatenate([rng.choice(pos, k, replace=False), rng.choice(neg, k, replace=False)])
    return DetectorModel(clf, iso, cutoff, X[bg_idx], threshold=threshold)
