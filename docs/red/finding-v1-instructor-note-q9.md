# Instructor review note: Q9, SARIF delivery for API-03 (SRS M01-04)

**From:** Ahmed Tamer (Red, CNC 418) · **Date:** 2026-12-12 · **Status:** information for the
next review; not sent; blocks nothing

## Requirement

SRS **M01-04** (Verified Findings Ingestion API, API-03): "Expose POST /api/v1/findings
accepting standardized JSON and SARIF 2.1.0 payloads from Red Team, validating schema
integrity and rejecting unverified findings."

SRS **M04-04** (Chained JSON & SARIF 2.1.0 Exporter): "Export verified findings with CWE,
STRIDE, MITRE ATT&CK ID, CVSS vector, reproducible PoC, and ordered chain_steps array to
M01-04."

## Team interpretation

Each verified finding is sent as **one JSON POST** to `/api/v1/findings`. The body holds the
structured finding fields (CWE, STRIDE, MITRE ATT&CK ID, CVSS vector and score, PoC, ordered
`chain_steps`). It also holds a `sarif` field containing a **complete SARIF 2.1.0 log** for
that finding. Red also produces a standalone `.sarif` file with the same log. Validating every
SARIF log against the official OASIS SARIF 2.1.0 schema in CI is planned (not yet in place).

This follows the approved team plan (p.16) and Shared Technical Standards §6.1. It means every
API-03 request carries both a standardized JSON payload and a SARIF 2.1.0 payload, validated
together.

## What needs clarification

Does "accepting standardized JSON **and** SARIF 2.1.0 payloads" allow SARIF to arrive
**embedded in the JSON body**? Or does the instructor expect GRC's endpoint to accept a
**standalone SARIF 2.1.0 document** as its own request body, for example with content type
`application/sarif+json`?

* If embedded SARIF is acceptable, no change is needed.
* If a standalone SARIF request is expected, GRC would add a second accepted body form to
  API-03 and Red would send the standalone log. That is an `openapi.yaml` change needing all
  three members' approval. The Red builder already produces that log, so Red's change is
  small.
