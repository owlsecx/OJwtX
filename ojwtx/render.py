from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_engine import grade_color
from .batch_bearer import extract_tokens_from_text
from .claims_analyzer import render_claims_report
from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label
from .jwt_core import b64url_decode
from .ui_primitives import ask, err, info, print_header, section, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDER FINDINGS / REPORT
# ═══════════════════════════════════════════════════════════════


def render_findings(findings: List[Dict[str, str]], show_pass: bool = True) -> None:
    if not findings:
        warn("No findings.")
        return
    order = {s: i for i, s in enumerate(SEVERITIES)}
    ordered = sorted(findings, key=lambda f: order.get(f.get("severity", "info"), 99))
    for f in ordered:
        if not show_pass and f.get("severity") == "pass":
            continue
        print(f"  {sev_label(f['severity'])} {color(f['title'], C.WHITE)}")
        if f.get("detail"):
            wrap_print(f["detail"], indent=10, clr=C.DIM)
        if f.get("fix") and f.get("severity") not in ("pass", "info"):
            wrap_print("Fix: " + f["fix"], indent=10, clr=C.CYAN)
        if f.get("evidence"):
            wrap_print("Evidence: " + f["evidence"], indent=10, clr=C.ORANGE)

def render_grade(report: Dict[str, Any]) -> None:
    section("Grade")
    g = report.get("grade", "?")
    score = report.get("score", 0)
    print(f"  │  {grade_color(g)}  {color(f'{score}/100', C.WHITE)}")
    counts = report.get("counts") or {}
    parts = "  ".join(
        f"{color(s[:1].upper(), _SEV_COLOR.get(s, C.WHITE))}={counts.get(s, 0)}"
        for s in ("critical", "high", "medium", "low", "info", "pass")
    )
    print(f"  │  {parts}")

def render_decode(decoded: Dict[str, Any]) -> None:
    print_header("JWT Decode")
    if decoded.get("error"):
        err(decoded["error"])
        return
    render_claims_report(decoded)
    if decoded.get("signature_b64"):
        section("Signature (base64url)")
        sig = decoded["signature_b64"]
        print(f"  {color(sig[:80] + ('…' if len(sig) > 80 else ''), C.DIM)}")
        try:
            raw = b64url_decode(sig)
            info(f"signature bytes: {len(raw)}")
        except ValueError as e:
            warn(f"signature decode: {e}")

def render_audit_report(report: Dict[str, Any], show_pass: bool = True) -> None:
    print_header("Security Audit")
    dec = report.get("decoded") or {}
    if dec.get("error"):
        err(dec["error"])
    else:
        info(f"alg={dec.get('alg') or '—'}  kid={dec.get('kid') or '—'}  "
             f"typ={dec.get('typ') or '—'}  size={dec.get('size', 0)}B")
    render_grade(report)
    section("Findings")
    render_findings(report.get("findings") or [], show_pass=show_pass)

def _ask_token(prompt: str = "Paste JWT (or path starting with @)") -> Optional[str]:
    raw = ask(prompt)
    if not raw:
        return None
    if raw.startswith("@") or (raw.startswith("/") and Path(raw).expanduser().is_file()):
        path = raw[1:] if raw.startswith("@") else raw
        try:
            text = Path(path.strip("'\"")).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            err(f"Cannot read file: {e}")
            return None
        # first JWT-like line or whole stripped content
        toks = extract_tokens_from_text(text)
        if toks:
            return toks[0]
        line = text.strip().splitlines()[0].strip() if text.strip() else ""
        return line or None
    return raw
