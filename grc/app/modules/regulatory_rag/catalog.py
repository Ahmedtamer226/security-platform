"""The seven required frameworks (SRS M08-01).

GRC ships NO official regulatory text. Each framework is indexed at start-up from a
team-authored summary baseline (see ``baselines.py``), labelled as such; a legally
obtained copy uploaded by an administrator is indexed next to it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Framework:
    framework_id: str  # same identifiers as assets.applicable_standards
    name: str
    publisher: str
    obtain_from: str  # where an authorized copy can be obtained
    clause_style: str  # which clause detector applies (see clauses.py)


FRAMEWORKS: tuple[Framework, ...] = (
    Framework(
        "ISO-27001",
        "ISO/IEC 27001 Information security management systems",
        "ISO/IEC",
        "Purchased or institution-licensed copy (copyrighted)",
        "iso",
    ),
    Framework(
        "ISO-42001",
        "ISO/IEC 42001 Artificial intelligence management system",
        "ISO/IEC",
        "Purchased or institution-licensed copy (copyrighted)",
        "iso",
    ),
    Framework(
        "PCI-DSS",
        "Payment Card Industry Data Security Standard",
        "PCI SSC",
        "PCI SSC document library, under its licence agreement",
        "pci",
    ),
    Framework(
        "GDPR",
        "Regulation (EU) 2016/679 (General Data Protection Regulation)",
        "European Union",
        "EUR-Lex (official journal)",
        "article",
    ),
    Framework(
        "NIST-800-53",
        "NIST SP 800-53 Security and Privacy Controls",
        "NIST",
        "NIST Computer Security Resource Center (public domain)",
        "nist_control",
    ),
    Framework(
        "NIST-800-30",
        "NIST SP 800-30 Guide for Conducting Risk Assessments",
        "NIST",
        "NIST Computer Security Resource Center (public domain)",
        "section",
    ),
    Framework(
        "EG-PDPL",
        "Egypt Personal Data Protection Law, Law No. 151 of 2020",
        "Arab Republic of Egypt",
        "Official Gazette (Al-Jarida Al-Rasmiya)",
        "article",
    ),
)
BY_ID = {f.framework_id: f for f in FRAMEWORKS}
# Any other uploaded regulation ("unseen regulation", M08-02) uses this id and the generic
# clause detector.
OTHER = "OTHER"
