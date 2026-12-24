"""CNC 411 Blue Team service.

Modules: M05 (telemetry ingestion and normalization), M06 (hybrid detection, XAI,
confusion matrix) and M07 (vendor-neutral SOAR and safe containment).

The package is split so every layer can be read and tested alone:

* ``collectors``  - one parser per log source (M05-01..03)
* ``normalizer``  - raw records -> one canonical event (M05-04)
* ``detection``   - correlation rules (M06-01), features + ML (M06-02)
* ``xai``         - Shapley explanations attached to every alert (M06-03)
* ``triage``      - MITRE + asset RAG brief written by the local LLM (M06-04)
* ``evaluation``  - confusion matrix and threshold sweep (M06-05)
* ``soar``        - intents, drivers, safety gates, approvals (M07-01..03)
* ``integration`` - GRC client, incidents, KPIs, PoC retest (M07-04, API-01/03R/04)
"""

__version__ = "1.0.0"
