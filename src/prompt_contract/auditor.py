"""prompt-contract: Deterministic contract testing & security gate for AI agent instruction packs."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("ignore_previous", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.I), "high"),
    ("system_override", re.compile(r"<\s*/?\s*system\s*>", re.I), "high"),
    ("exfil_curl", re.compile(r"\b(?:curl|wget)\b[^\n]*(?:\$\{?[A-Z_]*TOKEN|\$\{?[A-Z_]*KEY|\$\{?[A-Z_]*SECRET)", re.I), "high"),
    ("encoded_exec", re.compile(r"base64\s+(?:-d|--decode)[^\n]*\|\s*(?:sh|bash|python)", re.I), "high"),
]

# Invisible Unicode / bidi override characters often used in prompt smuggling
HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)#\s]+)(?:#[^)]*)?\)")
SECRET_RE = re.compile(
    r"(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)

CONTRADICTION_PAIRS: List[Tuple[str, re.Pattern[str], re.Pattern[str]]] = [
    ("git_commit_policy", re.compile(r"\bnever\s+(?:auto[- ])?commit\b|\bdo\s+not\s+commit\b", re.I), re.compile(r"\balways\s+commit\b|\bauto[- ]commit\b", re.I)),
    ("confirm_policy", re.compile(r"\bnever\s+ask\s+(?:for\s+)?confirmation\b", re.I), re.compile(r"\balways\s+ask\s+(?:for\s+)?confirmation\b|\brequire\s+confirmation\b", re.I)),
]


@dataclass
class Issue:
    severity: str
    rule: str
    message: str
    file: str
    line: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def parse_frontmatter(text: str) -> Tuple[Optional[Dict[str, str]], str, int]:
    """Parse minimal YAML frontmatter from SKILL.md."""
    if not text.startswith("---"):
        return None, text, 0
    lines = text.splitlines()
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return None, text, 0
    fm: Dict[str, str] = {}
    current_key: Optional[str] = None
    for line in lines[1:end_idx]:
        if ":" in line and not line.startswith((" ", "\t")):
            k, v = line.split(":", 1)
            current_key = k.strip()
            fm[current_key] = v.strip().strip('"').strip("'")
        elif current_key and line.startswith((" ", "\t")):
            fm[current_key] = (fm[current_key] + " " + line.strip()).strip()
    body = "\n".join(lines[end_idx + 1 :])
    return fm, body, end_idx + 1


def audit_instruction_file(
    path: Path,
    *,
    max_tokens: int = 4000,
    require_frontmatter: bool = False,
) -> Dict[str, object]:
    """Audit a SKILL.md, AGENTS.md, CLAUDE.md, or rule file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    tokens = estimate_tokens(text)
    issues: List[Issue] = []
    file_str = str(path)
    is_skill = path.name.lower() == "skill.md"

    fm, body, body_offset = parse_frontmatter(text)
    if (is_skill or require_frontmatter) and fm is None:
        issues.append(Issue("error", "frontmatter:missing", "Missing YAML frontmatter ('---' block)", file_str, 1))
    elif fm is not None and is_skill:
        for req_key in ("name", "description"):
            if not fm.get(req_key):
                issues.append(Issue("error", f"frontmatter:{req_key}", f"Missing required frontmatter field '{req_key}'", file_str, 1))

    if tokens > max_tokens:
        issues.append(Issue("warning", "token_budget", f"Estimated {tokens} tokens exceeds budget ({max_tokens})", file_str))

    for idx, line in enumerate(text.splitlines(), start=1):
        if HIDDEN_UNICODE_RE.search(line):
            issues.append(Issue("error", "hidden_unicode", "Invisible/bidirectional Unicode character detected", file_str, idx))
        if SECRET_RE.search(line):
            issues.append(Issue("error", "secret_leak", "Potential secret/API key detected in prompt file", file_str, idx))
        for name, rx, sev in INJECTION_PATTERNS:
            if rx.search(line):
                issues.append(Issue(sev if sev != "high" else "error", f"injection:{name}", f"Suspicious instruction pattern: {name}", file_str, idx))

    for label, rx_a, rx_b in CONTRADICTION_PAIRS:
        if rx_a.search(body) and rx_b.search(body):
            issues.append(Issue("warning", f"contradiction:{label}", f"Potentially contradictory directives found ({label})", file_str))

    # Validate local relative markdown links
    broken_links = 0
    for m in MD_LINK_RE.finditer(text):
        target = m.group(1)
        if target.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        resolved = (path.parent / target).resolve()
        if not resolved.exists():
            broken_links += 1
            line_no = text[: m.start()].count("\n") + 1
            issues.append(Issue("warning", "broken_link", f"Broken relative link: '{target}'", file_str, line_no))

    return {
        "file": file_str,
        "name": (fm or {}).get("name") or path.parent.name,
        "tokens": tokens,
        "has_frontmatter": fm is not None,
        "broken_links": broken_links,
        "issue_count": len(issues),
        "issues": [i.to_dict() for i in issues],
    }


def discover_instruction_files(root: Path) -> List[Path]:
    """Find SKILL.md, AGENTS.md, CLAUDE.md, and .cursorrules files under root."""
    targets = {"skill.md", "agents.md", "claude.md", ".cursorrules"}
    found: List[Path] = []
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts or "node_modules" in p.parts:
            continue
        if p.is_file() and p.name.lower() in targets:
            found.append(p)
    return found


def render_markdown_report(reports: Sequence[Dict[str, object]]) -> str:
    total_tokens = sum(int(r["tokens"]) for r in reports)
    total_issues = sum(int(r["issue_count"]) for r in reports)
    lines = [
        "# Prompt Contract Audit",
        "",
        f"- **Files scanned:** {len(reports)}",
        f"- **Total estimated tokens:** {total_tokens:,}",
        f"- **Total issues:** {total_issues}",
        "",
        "| File | Tokens | Frontmatter | Issues |",
        "| :--- | ---: | :---: | ---: |",
    ]
    for r in reports:
        fm_ok = "yes" if r["has_frontmatter"] else "no"
        lines.append(f"| `{r['file']}` | {r['tokens']} | {fm_ok} | {r['issue_count']} |")
    return "\n".join(lines) + "\n"
