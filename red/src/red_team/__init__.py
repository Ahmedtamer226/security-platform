"""CNC 418 Red Team service.

Package map (SRS feature IDs):

* ``scope``         - M04-01 hard-coded target allowlist (Milestone 1, implemented)
* ``models``        - ASM and PoC Replay contract models (Milestone 1, implemented)
* ``recon``         - M02-01 recon, target ranking, Attack Surface Map
* ``orchestrator``  - M03-01..04 memory, context inspection, chain planning, loop control
* ``engines``       - M02-02..05 the four offensive domains
* ``verification``  - M04-02/03 deterministic verifiers and anti-hallucination gate
* ``reporting``     - M04-04 JSON + SARIF 2.1.0 export to API-03

Every outbound request in every package goes through ``red_team.scope``.
"""

__version__ = "0.1.0"
