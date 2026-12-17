"""SARIF 2.1.0 builder for one verified finding (M04-04, ADR-004 D3 and D6). Red-internal.

Builds the ``sarif`` value of a Finding v1.0 with exactly the closed structure of
the Shared Technical Standards s.6.1 example: one run with one result whose
``ruleId`` is the CWE, ``message.text`` the finding's title and ``level`` the
D6 band of the CVSS score. Every value comes from the verified PoC in code;
nothing here comes from LLM output [SRS A-03].

The output is deterministic: the same PoC and title give the same log, with a
fixed key order.
"""

from __future__ import annotations

from typing import Any

from red_team import __version__
from red_team.models.finding import SARIF_VERSION, sarif_level
from red_team.models.poc import PocReplay

TOOL_NAME = "red-team-agent"


def build_sarif(poc: PocReplay, *, title: str) -> dict[str, Any]:
    """The SARIF 2.1.0 log for the finding that carries ``poc``.

    ``title`` becomes ``message.text`` and must be the Finding's ``title``.
    """
    if not isinstance(poc, PocReplay):
        raise TypeError("build_sarif needs a verified PocReplay")
    vuln = poc.vulnerability
    return {
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": {"name": TOOL_NAME, "version": __version__}},
                "results": [
                    {
                        "ruleId": vuln.cwe,
                        "level": sarif_level(vuln.cvss_score).value,
                        "message": {"text": title},
                    }
                ],
            }
        ],
    }
