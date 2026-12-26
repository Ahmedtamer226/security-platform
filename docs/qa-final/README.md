# Security Platform | acceptance review, 26 December 2026

**Decision — hold full sign-off.** The tested defensive workflows and archived-finding intake are suitable for a scoped demonstration. The [shared GRC upgrade and verified backup](upgrade/README.md) are complete. All 29 counts matched immediately after migration 0004 and 944 post-upgrade regression tests passed. No new live campaign was executed. A populated offensive workflow and live sensor acceptance remain open.

[59-feature matrix](matrix.md) · [Test and browser excerpts](results.txt) · [36 route observations](routes.json) · [Post-restart readback](readback.json)

## Final handoff

At 16:28 Cairo time on 26 December 2026 Docker reported all four platform services healthy. Both files in the offline backup matched the manifest and the retained rollback image matched its recorded ID. This final check used read-only inspection. The initial 3,513 passes and one skip overlap the 944 later passes. No suites were repeated for handoff.

**Mandatory coverage** spans 12 principal paths with direct evidence, 26 partial and 13 without fresh functional acceptance. All eight stretch features remain open. The [matrix](matrix.md) gives an individual verdict for every ID. The shared upgrade closed the deployment blocker without changing those grades.

| Remaining acceptance area | Outstanding evidence |
|---|---|
| Red and integration, M01-03, M02 to M04 | Populated campaign and audit trail, ranking, stage correlation, progress, fresh verification and export, compatibility across labs, Juice Shop SPA/API coverage and WebGoat health. Clean-browser Red reads returned 401 without a service credential. |
| LLM, M02-04 | Earlier chatbot leak evidence only. Indirect injection, RAG and summarization coverage, downstream output handling and a campaign-linked Red GUI result remain unverified. |
| Blue, M01-05, M05 to M07 | Live perimeter pairs, Windows AD/Sysmon with overhead measurement, Linux auditd, feature exclusion, ML sensitivity, incident explanations, enforcement and timing. Three sample incidents were unmapped and three had failed status. Shared Blue returned empty live lists. |
| Governance, M08 to M12 | Seven summaries yielded no modal-duty matches. Four legacy governance records have empty new fields. Mapping review, drift, AI rationale, complete lineage, threat model, scoring checks, residual-risk change, remaining treatments, optimizer, exception approval, SLA and escalation checks remain. |
| Cross-cutting | All-control and responsive coverage, intermittent aborted requests, standalone evidence, design questions and E01 to E08. |

[Proposed change list](CHANGE-LIST.md) | [Migration and recovery evidence](upgrade/README.md)

## Original acceptance run, before the shared upgrade

The sections below record the initial isolated test campaign. The [post-upgrade addendum](upgrade/README.md) supersedes its GRC deployment observations.

The checkout was at aeba1e43324627c2b6a7479953980839d2bcfe73 with local edits. The matrix reconciles 51 mandatory and eight stretch IDs with the original Enterprise SRS PDF under docs/reference. This pass found direct evidence for the main path of 12 mandatory features, partial evidence for 26, and no fresh functional verdict for 13. No stretch feature received full acceptance. These are conservative run-specific assessments, independent of prior verification.

Playwright drove real Chromium against the local frontend on 8090. Browser settings in fresh contexts pointed to isolated integrated services on loopback ports 18001–18003. Disposable roles were admin, Red operator, SOC analyst and CISO. Only the frontend was redeployed on the shared stack. No shared database write, account change, migration, campaign, commit or push. The credentials edit was removed from source. The previous value was not printed, tested or rotated. If it was a real credential, the owner should rotate it and check any copies outside this checkout.

The first isolated stack used installed images, bundled telemetry samples and a fresh SQLite database. GRC on that stack used hashing and disabled LLM generation. For regulatory acceptance, a second isolated GRC on 18101 used the checkout application, migration 0004, a writable Chroma directory and separate Ollama with installed models mounted read-only. It had its own database. Results from those two environments must not be presented as one simultaneous full-stack demonstration. The lab-offline badge in isolated screenshots is expected because no offensive labs were attached. Screenshots use synthetic records and masks over password, email, textarea and preformatted fields.

## Final regression

| Suite | Result | Time |
|---|---|---|
| Red | 2,984 passed, 1 skipped | 37.14 s |
| Blue | 160 passed, 1 warning | 98.01 s |
| GRC | 240 passed, 19 warnings | 89.34 s |
| Frontend | 129 passed across 21 files | Docker test stage finished at 8.016 s |

**3,513 passed, one skipped, zero failures in completed runs.** Windows lacked symlink creation rights for Red test_run_mode.py line 232. Early Windows sandbox attempts hit pytest temp directory permissions and stalls. The complete Red and Blue runs used separate fresh temp directories outside the sandbox with their test network guards. GRC ran in a network-disabled container against read-only source. The final frontend image passed typecheck, Vitest and Vite build. The automated suites include test doubles. Browser acceptance used live services with no fabricated responses.

## Confirmed defects and retests

- **Campaign authentication.** The old 8090 bundle index-f145EWD_.js sent only the service header despite GRC login 200. The checkout already included the bearer header. Rebuilding and replacing the frontend restored it. Compare [original 401](before.png), [administrator](after.png) and [Red operator](operator.png). For safety Playwright intercepted the outgoing campaign POST and replaced its body with an invalid JSON array. The real server checked authorization before validating the body. Before deployment the operator-required error appeared. Afterward both headers were present, both permitted roles reached HTTP 400 and the run count stayed zero. Separate API checks returned 403 for SOC and CISO, 401 without the service credential. This verifies the authorization boundary only. No backend permissions changed.
- **GRC browser requests.** GRC CORS rejects the service header sent by the old exercise and asset client. Browser calls now use the signed-in bearer, wait for a user and scope caches to host and user ID. CISO had no exercise-end control. Admin ended the exercise successfully. API-01 returned all required fields, with 43.3 ms p95 and 48.5 ms maximum over 50 local sequential reads.
- **Credential safety.** Restored the tracked synthetic ProbeKit defaults and omitted credentials from its representation. Added a regression for custom values. GRC signing now preserves password whitespace and clears the password and signature confirmation on submission. Verified both cleared after [BIA sign-off](bia-signed.png).
- **Blue response parsing.** A null asset ID on unmapped evidence made the client reject entire lists. The [original error](blue-before.png) reproduced with real data. Only the ID was made nullable and numeric IDs are still rejected. Registry aggregation ignores unidentified assets. [Alerts](alerts.png), [events](events.png) and [incidents](incidents.png) populated on retest.
- **Treatment and layout.** The form marked required risk reduction optional. Blank now disables submission while zero remains valid for acceptance. Fixed toolbar overflow observed with an active exercise and signed-in admin. Header width checks passed at 1440 by 960. Smaller widths were not comprehensively tested.

## Evidence by workflow

**Red and M02-04.** The [archived audit](../audit/m02-04-llm-final-acceptance-2026-12-26.md) and [sanitized reconstruction](../evidence/m02-04-final-acceptance/isolated_submission_finding.sanitized.json) support the prior chatbot leakage case. Rebinding only the outer exercise ID failed with 422. Rebinding the corresponding references throughout the isolated copy resulted in 201 and an inherent-risk update. An unverified copy returned 422. Direct SQLite readback found one high finding, one SARIF 2.1.0 run and one linked risk with inherent and residual scores of 20. [Risk register](risks.png) and [posture](posture.png) show downstream effects. The Red findings view reads campaign records. An archived submission to GRC does not create a campaign record.

Indirect injection remains historical unit evidence only. The prior audit found no downstream renderer supporting an insecure-output claim. RAG and summarization endpoint exposure were not established. Defensive regulatory RAG checks do not satisfy that Red criterion. No live targeting, discovery, attack compatibility, verification, run progress or fresh export was tested. The [targets view](targets.png) had no isolated run. Juice Shop landing-page availability establishes neither SPA coverage nor API coverage. No endpoint completeness or attackability conclusion is justified.

| Local service | Non-invasive availability evidence |
|---|---|
| DVWA | Landing HEAD 302 |
| WebGoat | /WebGoat/ HEAD 302, Docker health unhealthy |
| crAPI | Proxy HEAD 200, web container healthy |
| Juice Shop | Internal proxy spider confirmed root resource |
| Flask | Internal HEAD 200 |
| Chatbot | Internal healthz 200 |

**Blue.** SOC [ingestion](ingest.png) parsed 1,606 records across seven source categories. The application returned 58 evidence rows, nine alerts, ten distinct [MITRE techniques](mitre.png) and eight incidents. Three ML-only alerts remained after filtering. All nine had feature explanations and alert briefs. Event, [XAI](xai.png) and incident drawers opened. [Model evaluation](evaluation.png) displayed existing results. No independent training run or threshold study. Five incidents received 201 and matched the imported finding's exercise. Three were withheld for unregistered addresses. Blue reported four pending approvals, three failed and one executed. No real containment effect was established. A shared exercise alone does not prove causal attribution or a residual-risk decrease.

**GRC.** Admin compared [methods](compare.png), submitted [acceptance](pending.png) and ran optimization. CISO [signed](signed.png) and logged out. Invalid BIA timing 60 + 30 above 60 returned 422. Valid timing 60 + 30 within 240, RPO 15, persisted and generated a [recovery recommendation](recovery.png). Active-exercise AAR request returned 409. Admin ended the [exercise](exercises.png) and read the [generated review](review.png). Audit export downloaded 5,080 bytes. After restart the database contained 15 assets, one finding, five incidents, two approved requests, four approval events, one BIA and one AAR.

**Regulation and AI.** The first disposable configuration lacked a writable vector store path. It recorded an index failure and correctly refused unsupported drafting. At initial test time both installed and shared GRC OpenAPI specifications lacked the obligations route. The former shared image lacked migration 0004. Running current application code against that old schema failed due to missing governance columns. The separate checkout instance applied 0004 and used /data/chroma. [Upload](indexed.png) returned 202, [obligations](obligations.png) 200 and import 201. Seven baselines plus the PDF indexed. Two custom requirements persisted. [Retrieval](knowledge.png) used nomic-embed-text:v1.5, Chroma and local Qwen 2.5 3B, correctly answering weekly for the test clause. [Policy generation](policy.png) produced policy, standard and SOP drafts. A [model record](model.png) was read. The [AI result](rationale.png) said unrelated for the chosen pair. A separate [manual mapping](mapping.png) persisted as proposed, with [traceability](trace.png) and [gap analysis](gaps.png) displayed. Review, drift and SLA audit remain incomplete.

## Coverage limits and release gates

All 36 configured routes were visited via the sidebar across multiple passes. Route observations record main-panel text lengths, rows, button counts, selector interactions and keyword matches. Keywords such as failed may describe an incident. Counts do not mean every control was exercised. Slow route changes initially captured loading screens or previous panels. Affected routes were revisited. No uncaught page exception was recorded. Intermittent aborted health, exercise and incident requests occurred under load, with temporary offline displays. A signed-out or ended exercise can yield an expected active-exercise 404. Console and network logs were not uniformly clean. Settings writes, all action permutations, mobile widths, live sensor capture and every approval or containment branch remain outside the completed checks.

1. Shared upgrade completed with approval. Review empty legacy AI governance fields, baseline obligation extraction and browser errors detailed in the [upgrade evidence](upgrade/README.md).
2. Resolve unhealthy WebGoat and supply independent perimeter, AD/Sysmon and Linux auditd capture. Sample files establish parser behavior only.
3. Reconcile unmapped assets and failed Blue outcomes before claiming closed-loop risk reduction. Confirm browser stability under concurrent model and data requests.
4. Retain separate evidence for the unverified Red, standalone deployment and stretch requirements. The run used synthetic inputs, local services, human approvals and integrated mode. This is partial evidence for assumptions A-01 through A-04. Contract exchange supports DEP-01. DEP-02 feature exclusion and OQ-01 through OQ-04 design sign-off were not independently certified.

## Demonstration sequence

Use the saved evidence for a read-only demonstration. Open the [dashboard](dashboard.png), show the authentication comparison, then follow the archived finding to the risk register and database. Switch to SOC ingestion, ML filtering and MITRE, then reconcile five incident deliveries with three withheld records. Demonstrate pending acceptance, CISO signature, BIA and the AAR. Finish with the separate checkout's PDF obligations, cited retrieval and three policy drafts. Show the [upgraded shared governance view](upgrade/governance.png) and distinguish the seven baseline summaries from the positive synthetic PDF example.

The five disposable qa418x containers were stopped with their data retained. The four shared platform services were healthy at handoff. Temporary automation and raw logs are local-only under runs/qa-local. The scripts depend on their original working paths and temporary containers.
