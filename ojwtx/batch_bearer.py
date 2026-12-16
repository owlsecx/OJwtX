from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import re
import sys

from .audit_engine import grade_color, run_audit
from .colour_design_system import C, color
from .finding_model import finding
from .ui_primitives import print_header, progress_bar, section, stamp, table

# ═══════════════════════════════════════════════════════════════
# BATCH + BEARER EXTRACTION
# ═══════════════════════════════════════════════════════════════


_BEARER_RE = re.compile(
    r"(?:Authorization\s*[:=]\s*)?Bearer\s+([A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*(?:\.[A-Za-z0-9_\-+=/]*)?)",
    re.IGNORECASE,
)
_JWT_LOOSE_RE = re.compile(
    r"\b(eyJ[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*(?:\.[A-Za-z0-9_\-+=/]*)?)\b"
)

def extract_tokens_from_text(text: str) -> List[str]:
    """Extract Bearer tokens and eyJ… JWT-looking strings from logs/HAR-like text."""
    found: List[str] = []
    seen = set()
    for rx in (_BEARER_RE, _JWT_LOOSE_RE):
        for m in rx.finditer(text or ""):
            tok = m.group(1).strip().rstrip(",;\"'")
            if tok and tok not in seen and tok.count(".") >= 1:
                seen.add(tok)
                found.append(tok)
    return found

def read_token_list(path: str) -> List[str]:
    """Read tokens from a file — one per line, or extract from free-form logs."""
    p = Path(path.strip().strip("'\"")).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    tokens: List[str] = []
    seen = set()
    # first pass: clean one-token-per-line
    for ln in text.splitlines():
        ln = ln.split("#", 1)[0].strip().strip("'\"")
        if not ln:
            continue
        if ln.lower().startswith("bearer "):
            ln = ln[7:].strip()
        if ln.count(".") >= 1 and " " not in ln and len(ln) > 20:
            if ln not in seen:
                seen.add(ln)
                tokens.append(ln)
    # second pass: extract from messy content if few clean lines
    if len(tokens) < 2:
        for t in extract_tokens_from_text(text):
            if t not in seen:
                seen.add(t)
                tokens.append(t)
    return tokens

def run_batch_audit(tokens: List[str], wordlist_path: Optional[str] = None,
                    skip_crack: bool = False, live: bool = True) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    total = len(tokens)
    for i, tok in enumerate(tokens, 1):
        if live:
            sys.stdout.write("\r" + progress_bar(i - 1, total, label=f"{i-1}/{total}"))
            sys.stdout.flush()
        try:
            rep = run_audit(tok, wordlist_path=wordlist_path, skip_crack=skip_crack, progress=False)
        except Exception as e:  # noqa: BLE001
            rep = {
                "token_preview": tok[:40], "decoded": {"error": str(e)},
                "findings": [finding("batch", "crash", "critical", "Auditor exception", str(e))],
                "counts": {"critical": 1}, "score": 0, "grade": "F",
                "audited_at": stamp(utc=True) + " UTC",
            }
        results.append(rep)
    if live and total:
        sys.stdout.write("\r" + progress_bar(total, total, label=f"{total}/{total}"))
        print()
    return results

def render_batch_summary(reports: List[Dict[str, Any]]) -> None:
    print_header(f"Batch Summary — {len(reports)} token(s)")
    print()
    rows: List[List[str]] = []
    for i, r in enumerate(reports, 1):
        c = r.get("counts") or {}
        crit = c.get("critical", 0) + c.get("high", 0)
        alg = (r.get("decoded") or {}).get("alg") or "?"
        rows.append([
            str(i),
            r.get("token_preview", "")[:36],
            grade_color(r.get("grade", "?")),
            str(r.get("score", 0)),
            alg,
            color(str(crit), C.RED if crit else C.GREEN),
        ])
    table(["#", "Token", "Grade", "Score", "alg", "C+H"], rows)
    # aggregate top issues
    worst: Dict[str, int] = {}
    for r in reports:
        for f in r.get("findings") or []:
            if f.get("severity") in ("critical", "high", "medium"):
                worst[f["title"]] = worst.get(f["title"], 0) + 1
    if worst:
        section("Most Common Issues")
        for t, n in sorted(worst.items(), key=lambda kv: -kv[1])[:10]:
            print(f"  │ {color(f'{n:>3}×', C.ORANGE)} {t}")
