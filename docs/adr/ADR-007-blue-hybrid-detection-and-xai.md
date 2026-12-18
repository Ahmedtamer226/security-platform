# ADR-007: Hybrid detection, XAI and the DEP-02 no-cheating rule (M06)

**Status:** Proposed (Blue Team) · **Date:** 2026-12-18 · **Owner:** Youssef

## Context

M06 needs deterministic correlation rules, a behavioural ML model on a balanced dataset,
an explanation on every detection (P0), LLM/RAG triage, and a labeled confusion matrix.
DEP-02 requires proof that `X-Exercise-Run-ID` is used for scoring only.

## Decision

1. **Rules + ML, merged.** Six rules (spraying, Kerberoasting, ARP spoofing, web payloads,
   IDOR enumeration, Linux privesc + persistence) give exact, explainable hits. A Random
   Forest (150 trees, depth 6, balanced, seed 42) scores 17 behavioural features per
   (entity, 5-minute window). An ML window that holds a rule's evidence enriches that
   alert instead of creating a duplicate.
2. **Why Random Forest:** strong on small tabular data, no scaling, robust to unused
   features, and exact tree-SHAP exists. A monotonic-constrained variant was tested and
   rejected (it raised false positives from 1 to 330 at the same threshold).
3. **XAI = Shapley values + rule reasons + log lines.** `shap.TreeExplainer` when
   installed; otherwise a seeded permutation estimator whose values add up exactly to
   `score - base_value`. The alert summary is generated from these, not by the LLM.
4. **Threshold 0.5.** On the unseen test set ML false alarms drop from 21 (0.4) to 1 (0.5),
   while recall only falls from 0.978 to 0.956; at 0.6 ML misses 17 windows. The hybrid
   reaches recall 1.0 / F1 0.942 because the rules cover what ML misses.
5. **E02 drift guard:** an Isolation Forest marks windows unlike the training data.
   Alerts just over the threshold (0.5-0.65), or unfamiliar with 0.35 <= score < 0.9, are
   `low_confidence`: never auto-contained, always sent to a human.
6. **DEP-02:** feature extraction accepts `NormalizedEvent.body()` only (no correlation
   sub-object), `assert_no_correlation_fields` refuses any leaked key, and a unit test
   proves that tagged and untagged copies of the same events give identical vectors.
7. **Triage (M06-04):** TF-IDF retrieval over a local MITRE knowledge base + API-01 asset
   context -> local Ollama JSON brief. The LLM only writes text; on any failure a template
   brief is used. Log lines are passed as quoted data (prompt-injection defence).

## Consequences

- Evaluation numbers are on synthetic data and must be presented as such.
- The rules' 10 window-level false positives come from benign events of the attacker's
  own host inside the attack window; this is a property of window-level scoring.
