"""Lint developer-facing docs, READMEs, and examples.

Enforces public documentation standards:
- Protocol internals belong in docs/CRYPTO.md, not developer READMEs or examples.
- No third-party brand names in docs or examples.
- Connected-app docs refer to the connecting account as a "user" (not "customer"
  or "tenant").
- Optional environment-supplied extra forbidden patterns via
  `CHAT_XDK_DOC_LINT_EXTRA_PATTERNS` (comma-separated regexes).
- No committed secrets or .env files.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .models import Finding, Verdict

DOC_GLOBS = (
    "README.md",
    "docs/API.md",
    "docs/go-prebuilts.md",
    "crates/*/README.md",
    "examples/README.md",
    "examples/*/README.md",
    "go/chatxdk/README.md",
)

# Wire/protocol details that belong only in docs/CRYPTO.md (checked in READMEs and examples).
CRYPTO_ONLY_TERMS = (
    (r"\bTBinaryProtocol\b", "TBinaryProtocol"),
    (r"\bMessageEntryHolder\b", "MessageEntryHolder"),
    (r"\bConversationMetadataChangeEvent\b", "ConversationMetadataChangeEvent"),
    (r"\bGroupMemberAddChange\b", "GroupMemberAddChange"),
    (r"\bGroupMemberRemoveChange\b", "GroupMemberRemoveChange"),
    (r"\bX9\.63\b", "X9.63 KDF"),
    (r"\bGHASH\b", "GHASH"),
)

# Third-party customer/partner brand names that must not appear in SDK docs or examples.
BRAND_NAMES = (
    (r"\bzoho\b", "Zoho"),
    (r"\bzendesk\b", "Zendesk"),
    (r"\bintercom\b", "Intercom"),
    (r"\bsalesforce\b", "Salesforce"),
    (r"\bhubspot\b", "HubSpot"),
    (r"\bsprinklr\b", "Sprinklr"),
    (r"\bhootsuite\b", "Hootsuite"),
    (r"\bfreshdesk\b", "Freshdesk"),
    (r"\bkhoros\b", "Khoros"),
    (r"\bsprout\s+social\b", "Sprout Social"),
)

# Connected-app terminology: the connecting account is always a "user".
CONNECTED_APP_NON_USER_TERMS = (
    (r"\bconnected\s+customer\b", "connected customer (use 'user')"),
    (
        r"\bcustomer(?:'s)?\s+(?:account|oauth|token|inbox|messages|keys|public\s+keys)\b",
        "customer account/token (use 'user')",
    ),
    (
        r"\btenant(?:'s)?\s+(?:account|oauth|token|inbox|messages|keys)\b",
        "tenant account/token (use 'user')",
    ),
)


def _strip_fenced_code(text: str) -> list[tuple[int, str]]:
    """Yield (1-based line_no, line) outside fenced code blocks."""
    in_fence = False
    out: list[tuple[int, str]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.match(r"^\s*```", line):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append((idx, line))
    return out


def _extra_patterns() -> list[tuple[str, str]]:
    raw = os.environ.get("CHAT_XDK_DOC_LINT_EXTRA_PATTERNS", "").strip()
    if not raw:
        return []
    return [(pat.strip(), pat.strip()) for pat in raw.split(",") if pat.strip()]


def lint_docs(repo_root: Path) -> list[Finding]:
    """Run developer-facing documentation and repository hygiene lints."""
    findings: list[Finding] = []
    extra = _extra_patterns()

    doc_files: list[Path] = []
    for pattern in DOC_GLOBS:
        doc_files.extend(sorted(repo_root.glob(pattern)))

    for path in sorted(set(doc_files)):
        rel = path.relative_to(repo_root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        is_api_md = rel == "docs/API.md"

        for line_no, line in _strip_fenced_code(text):
            for rx, label in extra:
                if re.search(rx, line, flags=re.I):
                    findings.append(
                        Finding(
                            severity=Verdict.WARN,
                            category="doc_lint",
                            binding="docs",
                            code="FORBIDDEN_TERM_LEAK",
                            symbol=f"{rel}:{line_no}",
                            message=f"{rel}:{line_no} mentions forbidden internal term '{label}'",
                        )
                    )
            for rx, label in BRAND_NAMES:
                if re.search(rx, line, flags=re.I):
                    findings.append(
                        Finding(
                            severity=Verdict.WARN,
                            category="doc_lint",
                            binding="docs",
                            code="BRAND_NAME_LEAK",
                            symbol=f"{rel}:{line_no}",
                            message=f"{rel}:{line_no} mentions third-party brand '{label}'",
                        )
                    )
            for rx, label in CONNECTED_APP_NON_USER_TERMS:
                if re.search(rx, line, flags=re.I):
                    findings.append(
                        Finding(
                            severity=Verdict.WARN,
                            category="doc_lint",
                            binding="docs",
                            code="CONNECTED_APP_TERMINOLOGY",
                            symbol=f"{rel}:{line_no}",
                            message=f"{rel}:{line_no} uses '{label}' instead of 'user'",
                        )
                    )
            if not is_api_md:
                for rx, label in CRYPTO_ONLY_TERMS:
                    if re.search(rx, line):
                        findings.append(
                            Finding(
                                severity=Verdict.WARN,
                                category="doc_lint",
                                binding="docs",
                                code="PROTOCOL_DETAIL_OUTSIDE_CRYPTO_MD",
                                symbol=f"{rel}:{line_no}",
                                message=f"{rel}:{line_no} leaks protocol detail '{label}' outside docs/CRYPTO.md",
                            )
                        )

    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        for tracked in proc.stdout.splitlines():
            base = Path(tracked).name
            if base == ".env" or base.endswith(".pem") or base.endswith(".key"):
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="doc_lint",
                        binding="repo",
                        code="SENSITIVE_FILE_TRACKED",
                        symbol=tracked,
                        message=f"Sensitive file '{tracked}' must not be tracked in git",
                    )
                )

    return findings
