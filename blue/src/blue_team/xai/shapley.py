"""M06-03 SHAP explanations for the ML detector.

Each ML score is split into one contribution per feature (a Shapley value):
``score = base_value + sum(contributions)``. A positive contribution pushed the window
towards "malicious", a negative one towards "benign". That is what the analyst sees,
instead of a bare confidence number.

Two engines, same meaning (interventional Shapley values against a background set):

* ``shap.TreeExplainer`` when the ``shap`` package is installed (exact, fast);
* a built-in permutation estimator otherwise. For every random feature order, the
  marginal contributions add up *exactly* to ``f(x) - f(background)``, so the
  additivity property holds for any number of permutations; more permutations only
  reduce the variance of each single value. Seeded, so results are reproducible.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

try:  # optional dependency
    import shap  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - depends on the environment
    shap = None


@dataclass
class Explanation:
    base_value: float
    values: np.ndarray          # one Shapley value per feature
    prediction: float
    engine: str

    def top(self, names: tuple[str, ...], x: np.ndarray, k: int = 5) -> list[dict]:
        order = np.argsort(-np.abs(self.values))
        out = []
        for i in order[:k]:
            if abs(self.values[i]) < 1e-9:
                continue
            out.append({"feature": names[i], "value": round(float(x[i]), 4),
                        "shap": round(float(self.values[i]), 4)})
        return out


def _predict_pos(model, X: np.ndarray) -> np.ndarray:
    return model.predict_proba(X)[:, 1]


def permutation_shap(model, x: np.ndarray, background: np.ndarray, *, n_perm: int = 64,
                     seed: int = 0) -> Explanation:
    rng = np.random.default_rng(seed)
    d = x.shape[0]
    nb = background.shape[0]
    perms = []
    for _ in range(n_perm // 2):
        p = rng.permutation(d)
        perms += [p, p[::-1]]  # antithetic pairs reduce variance
    # Build all rows at once: for each permutation and each background row, d+1 states.
    rows = np.empty((len(perms), nb, d + 1, d))
    for pi, p in enumerate(perms):
        cur = background.copy()
        rows[pi, :, 0, :] = cur
        for step, feat in enumerate(p, start=1):
            cur = cur.copy()
            cur[:, feat] = x[feat]
            rows[pi, :, step, :] = cur
    preds = _predict_pos(model, rows.reshape(-1, d)).reshape(len(perms), nb, d + 1)
    phi = np.zeros(d)
    for pi, p in enumerate(perms):
        deltas = np.diff(preds[pi], axis=1).mean(axis=0)  # mean over background rows
        phi[p] += deltas
    phi /= len(perms)
    base = float(_predict_pos(model, background).mean())
    pred = float(_predict_pos(model, x[None, :])[0])
    return Explanation(base, phi, pred, "permutation")


def explain(model, x: np.ndarray, background: np.ndarray, *, seed: int = 0) -> Explanation:
    pred = float(_predict_pos(model, x[None, :])[0])
    if shap is not None:
        try:
            explainer = shap.TreeExplainer(model, data=background, feature_perturbation="interventional",
                                           model_output="probability")
            vals = explainer.shap_values(x[None, :])
            vals = np.asarray(vals[1] if isinstance(vals, list) else vals)
            if vals.ndim == 3:  # (n, features, classes)
                vals = vals[..., 1]
            base = explainer.expected_value
            base = float(np.atleast_1d(base)[-1])
            return Explanation(base, vals[0], pred, "shap.TreeExplainer")
        except Exception:  # pragma: no cover - fall back to the built-in engine
            pass
    return permutation_shap(model, x, background, seed=seed)
