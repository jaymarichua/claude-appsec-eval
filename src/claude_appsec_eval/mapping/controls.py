"""Map CWE identifiers to OWASP Top 10 and Australian control references.

OWASP mappings follow the published CWE lists for OWASP Top 10:2021.
APRA CPS 234 citations refer to the July 2019 prudential standard.
Essential Eight citations refer to the ASD mitigation strategies. CPS 234
and the Essential Eight do not prescribe application-layer CWE controls;
the notes below record the relationship without inventing paragraph-level
application requirements that those documents do not contain.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from claude_appsec_eval.models import Finding, normalize_cwe

OWASP_TOP10_2021: dict[str, str] = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery (SSRF)",
}

# CWE -> OWASP Top 10:2021 category. Sources: OWASP Top 10:2021 mapped CWE lists.
CWE_TO_OWASP: dict[str, str] = {
    "CWE-22": "A01:2021",
    "CWE-78": "A03:2021",
    "CWE-89": "A03:2021",
    "CWE-269": "A01:2021",
    "CWE-285": "A01:2021",
    "CWE-287": "A07:2021",
    "CWE-347": "A02:2021",
    "CWE-502": "A08:2021",
    "CWE-639": "A01:2021",
    "CWE-732": "A01:2021",
    "CWE-798": "A07:2021",
    "CWE-862": "A01:2021",
    "CWE-918": "A10:2021",
    "CWE-1321": "A08:2021",
}

CPS234_CONTROLS = (
    {
        "id": "CPS 234 para 17",
        "title": "Maintain information security capability",
        "note": (
            "An APRA-regulated entity must actively maintain its information "
            "security capability with respect to changes in vulnerabilities and "
            "threats, including those resulting from changes to information assets "
            "or its business environment."
        ),
    },
    {
        "id": "CPS 234 para 21",
        "title": "Implementation of controls",
        "note": (
            "An APRA-regulated entity must have information security controls to "
            "protect its information assets that are commensurate with "
            "vulnerabilities and threats, the criticality and sensitivity of those "
            "assets, lifecycle stage, and the potential consequences of an incident."
        ),
    },
    {
        "id": "CPS 234 para 27",
        "title": "Testing control effectiveness",
        "note": (
            "An APRA-regulated entity must test the effectiveness of its "
            "information security controls through a systematic testing program. "
            "The nature and frequency of testing must be commensurate with the "
            "rate at which vulnerabilities and threats change and the materiality "
            "and frequency of change to information assets."
        ),
    },
)

ESSENTIAL_EIGHT_STRATEGIES: dict[str, str] = {
    "application_control": "Application control",
    "patch_applications": "Patch applications",
    "office_macros": "Configure Microsoft Office macro settings",
    "user_application_hardening": "User application hardening",
    "restrict_admin": "Restrict administrative privileges",
    "patch_os": "Patch operating systems",
    "mfa": "Multi-factor authentication",
    "backups": "Regular backups",
}

# Direct Essential Eight relationships. Application-layer injection and similar
# weaknesses are not Essential Eight strategies; those CWEs map to an empty list.
CWE_TO_ESSENTIAL_EIGHT: dict[str, tuple[str, ...]] = {
    "CWE-269": ("restrict_admin",),
    "CWE-732": ("restrict_admin",),
    "CWE-798": ("restrict_admin",),
    "CWE-287": ("mfa",),
}


@dataclass(frozen=True)
class ControlMapping:
    cwe: str
    owasp_id: str | None
    owasp_name: str | None
    cps234: tuple[dict[str, str], ...]
    essential_eight: tuple[dict[str, str], ...]
    notes: str

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["cps234"] = list(self.cps234)
        payload["essential_eight"] = list(self.essential_eight)
        return payload


def map_cwe(cwe: str) -> ControlMapping:
    normalized = normalize_cwe(cwe)
    owasp_id = CWE_TO_OWASP.get(normalized)
    owasp_name = OWASP_TOP10_2021.get(owasp_id) if owasp_id else None
    e8_keys = CWE_TO_ESSENTIAL_EIGHT.get(normalized, ())
    essential_eight = tuple(
        {"id": key, "title": ESSENTIAL_EIGHT_STRATEGIES[key]} for key in e8_keys
    )
    if essential_eight:
        notes = (
            "CPS 234 requires controls and systematic testing commensurate with "
            "vulnerabilities; it does not name CWEs. Essential Eight strategies "
            "listed here have a direct relationship to this weakness."
        )
    else:
        notes = (
            "CPS 234 requires controls and systematic testing commensurate with "
            "vulnerabilities; it does not name CWEs. This weakness has no direct "
            "Essential Eight strategy. The Essential Eight addresses operating-"
            "system and enterprise controls rather than application-layer defects."
        )
    return ControlMapping(
        cwe=normalized,
        owasp_id=owasp_id,
        owasp_name=owasp_name,
        cps234=CPS234_CONTROLS,
        essential_eight=essential_eight,
        notes=notes,
    )


def map_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    mapped: list[dict[str, Any]] = []
    for finding in findings:
        mapping = map_cwe(finding.cwe)
        mapped.append(
            {
                "cwe": finding.cwe,
                "file": finding.file,
                "line": finding.line,
                "severity": finding.severity,
                "controls": mapping.to_dict(),
            }
        )
    return mapped
