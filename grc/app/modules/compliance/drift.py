"""M09-03 / M09-04: which controls a Red finding speaks against.

An explicit, reviewable table from weakness class (CWE) to the baseline control
identifiers. It only proposes a link to check: it never changes a control's status.
"""

from __future__ import annotations

# weakness family -> (CWE ids, {framework_id: clause ids})
_FAMILIES: tuple[tuple[frozenset[str], dict[str, tuple[str, ...]]], ...] = (
    (  # injection, XSS, SSRF, traversal: unvalidated input
        frozenset({"CWE-20", "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-611", "CWE-918",
                   "CWE-1427"}),
        {"ISO-27001": ("A.8.26", "A.8.28"), "PCI-DSS": ("6.2", "6.4"), "NIST-800-53": ("SI-10",),
         "ISO-42001": ("A.6.2.4",)},
    ),
    (  # broken access control
        frozenset({"CWE-200", "CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"}),
        {"ISO-27001": ("A.5.15", "A.8.3"), "PCI-DSS": ("7.2", "7.3"),
        "NIST-800-53": ("AC-3", "AC-6"),
         "GDPR": ("Art. 25",)},
    ),
    (  # authentication and credentials
        frozenset({"CWE-259", "CWE-287", "CWE-307", "CWE-384", "CWE-521", "CWE-798"}),
        {"ISO-27001": ("A.5.17", "A.8.5"), "PCI-DSS": ("8.3",),
        "NIST-800-53": ("IA-2", "IA-5", "AC-7")},
    ),
)
# every verified weakness also speaks against vulnerability management and processing security
_ALWAYS: dict[str, tuple[str, ...]] = {
    "ISO-27001": ("A.8.8",),
    "PCI-DSS": ("6.3",),
    "NIST-800-53": ("RA-5", "SI-2"),
    "GDPR": ("Art. 32",),
}


def clauses_for(cwe: str, framework_id: str) -> set[str]:
    found = set(_ALWAYS.get(framework_id, ()))
    for cwes, controls in _FAMILIES:
        if cwe in cwes:
            found.update(controls.get(framework_id, ()))
    return found
