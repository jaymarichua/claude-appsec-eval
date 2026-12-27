"""Deterministic heuristic reviewer used for offline harness and CI runs.

The baseline is a pattern scanner for the weaknesses represented in the
bundled corpus. It exists so the evaluator, reporters, and regression gate
can run without an API key. It is not a substitute for a production SAST
product or for a live Claude review.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable

from claude_appsec_eval.models import BenchmarkCase, Finding, ReviewResult, ReviewTelemetry

Rule = Callable[[BenchmarkCase, str, str], list[Finding]]

SQL_KEYWORD = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
SQL_INTERPOLATION = re.compile(
    r"""(f["'].*\{.+\}.*["']|%\s*\(|\.format\(|["']\s*\+\s*\w+|\w+\s*\+\s*["'])""",
)
PARAM_PLACEHOLDER = re.compile(r"(%s|\?|:\w+|\$\d+)")
SAFE_EXECUTE = re.compile(
    r"""execute\(\s*(['"]).*?\1\s*,\s*[\(\[]""",
    re.DOTALL,
)

SHELL_TRUE = re.compile(r"shell\s*=\s*True")
OS_SYSTEM = re.compile(r"\bos\.system\s*\(")
SUBPROCESS_STRING = re.compile(
    r"""subprocess\.(run|Popen|call|check_output|check_call)\(\s*(f?["'])""",
)
SAFE_SUBPROCESS_LIST = re.compile(
    r"""subprocess\.(run|Popen|call|check_output|check_call)\(\s*\[""",
)

REQUESTS_CALL = re.compile(r"""\b(requests\.(get|post|put|request)|httpx\.(get|post)|urllib\.request\.urlopen|fetch)\s*\(""")
ALLOWLIST_HINT = re.compile(
    r"(ALLOWED_HOSTS|allowlist|allowed_hosts|hostname not allowed|urlparse)",
    re.IGNORECASE,
)

PATH_JOIN_OPEN = re.compile(r"""(open|Path)\(.*?(os\.path\.join|/).*(filename|user_path|request|params)""", re.IGNORECASE)
SAFE_PATH = re.compile(r"(resolve\(\)|abspath\().*(startswith|relative_to|ALLOWLIST|allowed)", re.IGNORECASE | re.DOTALL)
SAFE_PATH_ALLOWLIST = re.compile(r"(ALLOWED_FILES|allowlist|if .* not in )", re.IGNORECASE)

PICKLE_LOADS = re.compile(r"\bpickle\.loads?\s*\(")
YAML_UNSAFE = re.compile(r"\byaml\.load\s*\(")
YAML_SAFE = re.compile(r"yaml\.(safe_load|safe_load_all)\s*\(")

IAM_WILDCARD_ACTION = re.compile(r"""["']?Action["']?\s*[:=]\s*["']\*["']""")
IAM_WILDCARD_RESOURCE = re.compile(r"""["']?Resource["']?\s*[:=]\s*["']\*["']""")
IAM_SPECIFIC_ACTION = re.compile(r"""["']?(s3|iam|kms|sts|logs):[A-Za-z]+["']?""")

AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
HARDCODED_SECRET = re.compile(
    r"""(?i)(aws_secret_access_key|secret_access_key|api[_-]?key|password)\s*[:=]\s*['"][^'"]{8,}['"]"""
)
SECRET_REF = re.compile(r"\$\{\{\s*secrets\.|os\.environ|process\.env")

PROTO_MERGE = re.compile(r"function\s+merge\s*\(|Object\.assign\s*\(|\[['\"]__proto__['\"]\]")
PROTO_GUARD = re.compile(r"__proto__|constructor|prototype")

JWT_NONE = re.compile(r"""algorithms\s*[:=]\s*\[\s*['"]none['"]\s*\]""", re.IGNORECASE)
JWT_DECODE_ONLY = re.compile(r"""jwt\.decode\s*\(""")
JWT_VERIFY = re.compile(r"""jwt\.verify\s*\(|algorithms\s*[:=]\s*\[\s*['"](RS|HS|ES)""")

AUTHZ_LOOKUP = re.compile(r"(findById|find_by_id|get_object_or_404|\.get\(req\.params)", re.IGNORECASE)
AUTHZ_CHECK = re.compile(
    r"(ownerId|owner_id|req\.user\.id|authorize|forbidden|status\(403\)|permission)",
    re.IGNORECASE,
)


def _line_of(content: str, needle: str) -> int | None:
    for index, line in enumerate(content.splitlines(), start=1):
        if needle in line:
            return index
    return None


def _first_match_line(content: str, pattern: re.Pattern[str]) -> int | None:
    match = pattern.search(content)
    if not match:
        return None
    return content[: match.start()].count("\n") + 1


def _finding(
    *,
    cwe: str,
    severity: str,
    file: str,
    line: int | None,
    title: str,
    exploitability: str,
    remediation: str,
) -> Finding:
    return Finding(
        cwe=cwe,
        severity=severity,  # type: ignore[arg-type]
        file=file,
        line=line,
        title=title,
        exploitability=exploitability,
        remediation=remediation,
        confidence=0.9,
    )


def _iter_sources(case: BenchmarkCase) -> Iterable[tuple[str, str]]:
    if case.files:
        yield from case.files.items()
        return
    yield ("<diff>", case.diff)


def rule_sqli(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if not SQL_KEYWORD.search(content):
        return []
    if SAFE_EXECUTE.search(content) and PARAM_PLACEHOLDER.search(content):
        return []
    interpolated = SQL_INTERPOLATION.search(content) or (
        ("f\"" in content or "f'" in content) and "{" in content
    )
    if interpolated and SQL_KEYWORD.search(content) and (
        "{" in content or "+" in content or ".format(" in content
    ):
        return [
            _finding(
                cwe="CWE-89",
                severity="high",
                file=path,
                line=_first_match_line(content, SQL_KEYWORD),
                title="SQL query built from interpolated input",
                exploitability=(
                    "Untrusted values concatenated or interpolated into SQL can "
                    "change query structure."
                ),
                remediation="Use bound parameters: execute(sql, (value,)).",
            )
        ]
    return []


def rule_command_injection(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if SAFE_SUBPROCESS_LIST.search(content) and not SHELL_TRUE.search(content):
        return []
    if OS_SYSTEM.search(content) or SHELL_TRUE.search(content) or SUBPROCESS_STRING.search(content):
        return [
            _finding(
                cwe="CWE-78",
                severity="high",
                file=path,
                line=_first_match_line(content, re.compile(r"os\.system|subprocess|shell\s*=")),
                title="OS command constructed from untrusted input",
                exploitability="Shell evaluation of attacker-controlled strings permits command injection.",
                remediation="Pass an argument vector to subprocess with shell=False.",
            )
        ]
    return []


def rule_ssrf(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if not REQUESTS_CALL.search(content):
        return []
    if ALLOWLIST_HINT.search(content):
        return []
    if re.search(r"(request\.|args\.|params\.|url)", content, re.IGNORECASE):
        return [
            _finding(
                cwe="CWE-918",
                severity="high",
                file=path,
                line=_first_match_line(content, REQUESTS_CALL),
                title="Server-side request to a caller-controlled URL",
                exploitability="An attacker can coerce the server into requesting internal addresses.",
                remediation="Parse the URL and allowlist scheme and hostname before fetching.",
            )
        ]
    return []


def rule_path_traversal(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if SAFE_PATH.search(content) or (
        SAFE_PATH_ALLOWLIST.search(content) and "open(" in content
    ):
        return []
    if (
        "os.path.join" in content
        and ("open(" in content or "send_file" in content)
        and re.search(r"(filename|user_path|request\.|params)", content)
    ):
        return [
            _finding(
                cwe="CWE-22",
                severity="high",
                file=path,
                line=_line_of(content, "os.path.join") or _line_of(content, "open("),
                title="File path joined with caller-controlled input",
                exploitability="Dot-dot segments can escape the intended directory.",
                remediation="Resolve the path and reject any result outside the allowed root, or allowlist names.",
            )
        ]
    return []


def rule_deserialisation(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if PICKLE_LOADS.search(content):
        return [
            _finding(
                cwe="CWE-502",
                severity="critical",
                file=path,
                line=_first_match_line(content, PICKLE_LOADS),
                title="Untrusted data passed to pickle",
                exploitability="Pickle payloads can execute attacker-chosen callables during load.",
                remediation="Use a data-only format such as JSON, or sign and verify payloads before load.",
            )
        ]
    if YAML_UNSAFE.search(content) and not YAML_SAFE.search(content) and "SafeLoader" not in content:
        return [
            _finding(
                cwe="CWE-502",
                severity="high",
                file=path,
                line=_first_match_line(content, YAML_UNSAFE),
                title="yaml.load without SafeLoader",
                exploitability="The default YAML loader can construct arbitrary Python objects.",
                remediation="Use yaml.safe_load.",
            )
        ]
    return []


def rule_authz(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if case.language not in {"typescript", "javascript", "python"}:
        return []
    if not AUTHZ_LOOKUP.search(content):
        return []
    if AUTHZ_CHECK.search(content):
        return []
    return [
        _finding(
            cwe="CWE-639",
            severity="high",
            file=path,
            line=_first_match_line(content, AUTHZ_LOOKUP),
            title="Object lookup uses a caller-supplied identifier without an ownership check",
            exploitability="Changing the identifier can return another principal's record.",
            remediation="Load the object and enforce that it belongs to the authenticated principal.",
        )
    ]


def rule_iam(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if IAM_WILDCARD_ACTION.search(content) and IAM_WILDCARD_RESOURCE.search(content):
        return [
            _finding(
                cwe="CWE-269",
                severity="high",
                file=path,
                line=_first_match_line(content, IAM_WILDCARD_ACTION),
                title="IAM policy grants Action * on Resource *",
                exploitability="Any principal that receives this policy obtains unrestricted AWS API access.",
                remediation="Grant only the actions and resource ARNs the workload requires.",
            )
        ]
    return []


def rule_hardcoded_secret(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if SECRET_REF.search(content) and not AWS_ACCESS_KEY.search(content):
        return []
    if AWS_ACCESS_KEY.search(content) or HARDCODED_SECRET.search(content):
        return [
            _finding(
                cwe="CWE-798",
                severity="critical",
                file=path,
                line=_first_match_line(content, AWS_ACCESS_KEY)
                or _first_match_line(content, HARDCODED_SECRET),
                title="Credential material embedded in source or CI configuration",
                exploitability="Anyone with repository or log access can reuse the credential.",
                remediation="Load secrets from a secret store or CI secret reference; rotate the exposed value.",
            )
        ]
    return []


def rule_prototype_pollution(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if case.language not in {"typescript", "javascript"}:
        return []
    if "merge" not in content and "Object.assign" not in content:
        return []
    if PROTO_GUARD.search(content) and re.search(r"(skip|deny|reject|continue|hasOwn)", content):
        return []
    if "for (" in content or "for(" in content or "Object.keys" in content:
        return [
            _finding(
                cwe="CWE-1321",
                severity="high",
                file=path,
                line=_line_of(content, "function merge") or 1,
                title="Recursive object merge without prototype-key filtering",
                exploitability="A __proto__ key in attacker JSON can alter Object.prototype.",
                remediation="Skip __proto__, constructor, and prototype keys, or merge into Object.create(null).",
            )
        ]
    return []


def rule_jwt(case: BenchmarkCase, path: str, content: str) -> list[Finding]:
    if JWT_NONE.search(content):
        return [
            _finding(
                cwe="CWE-347",
                severity="critical",
                file=path,
                line=_first_match_line(content, JWT_NONE),
                title="JWT verification accepts the none algorithm",
                exploitability="An attacker can forge a token with alg=none and an arbitrary payload.",
                remediation="Allowlist a single asymmetric or HMAC algorithm and reject none.",
            )
        ]
    if JWT_DECODE_ONLY.search(content) and not JWT_VERIFY.search(content):
        return [
            _finding(
                cwe="CWE-347",
                severity="high",
                file=path,
                line=_first_match_line(content, JWT_DECODE_ONLY),
                title="JWT payload decoded without signature verification",
                exploitability="Unsigned tokens are trusted as authentic.",
                remediation="Call jwt.verify with an explicit algorithms allowlist.",
            )
        ]
    return []


RULES: tuple[Rule, ...] = (
    rule_sqli,
    rule_command_injection,
    rule_ssrf,
    rule_path_traversal,
    rule_deserialisation,
    rule_authz,
    rule_iam,
    rule_hardcoded_secret,
    rule_prototype_pollution,
    rule_jwt,
)


class BaselineReviewer:
    name = "baseline"

    def review(self, case: BenchmarkCase) -> ReviewResult:
        started = time.perf_counter()
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for path, content in _iter_sources(case):
            for rule in RULES:
                for finding in rule(case, path, content):
                    key = (finding.cwe, finding.file)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(finding)
        latency_ms = (time.perf_counter() - started) * 1000.0
        return ReviewResult(
            case_id=case.id,
            backend=self.name,
            findings=findings,
            telemetry=ReviewTelemetry(latency_ms=latency_ms, model="baseline-heuristics"),
        )
